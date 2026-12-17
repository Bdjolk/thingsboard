// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.service.secret.plaintext;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.server.common.data.AdminSettings;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.housekeeper.HousekeeperTask;
import org.thingsboard.server.common.data.page.KeysetIterable;
import org.thingsboard.server.common.msg.housekeeper.HousekeeperClient;
import org.thingsboard.server.common.msg.queue.ServiceType;
import org.thingsboard.server.dao.settings.AdminSettingsService;
import org.thingsboard.server.dao.tenant.TenantService;
import org.thingsboard.server.queue.discovery.PartitionService;
import org.thingsboard.server.queue.util.TbCoreComponent;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * Schedules the check for credentials saved as plain text.
 * <p>
 * Every {@code tick_ms} the node that owns the system tenant partition takes a Postgres advisory lock (so two nodes
 * never queue the check at the same time during rebalancing) and, when the last run, stored in the system
 * admin settings ({@value #STATE_SETTINGS_KEY}), is at least {@code interval_ms} old, queues one housekeeper task
 * per tenant. Restarts therefore never postpone the check by more than one tick.
 * <p>
 * The tasks are run by {@code PlainTextCredentialsCheckTaskProcessor}: the housekeeper retries a failed tenant and
 * reports it after the last attempt. Tenants (and the system) without an enabled "Plain-text credentials"
 * notification rule are not queued.
 */
@Slf4j
@TbCoreComponent
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(prefix = "security.plain_text_credentials_check", name = "enabled", havingValue = "true")
public class CredentialScanService {

    public static final String STATE_SETTINGS_KEY = "plainTextCredentialsCheck";
    // arbitrary constant, unique among the advisory locks of ThingsBoard
    static final long ADVISORY_LOCK_KEY = 0x7462_7074_6372_6564L;

    private final PlainTextCredentialsService plainTextCredentialsService;
    private final HousekeeperClient housekeeperClient;
    private final TenantService tenantService;
    private final PartitionService partitionService;
    private final AdminSettingsService adminSettingsService;
    private final DataSource dataSource;

    @Value("${security.plain_text_credentials_check.interval_ms:86400000}")
    private long intervalMs;
    @Value("${security.plain_text_credentials_check.batch_count:100}")
    private int batchCount;

    @Scheduled(initialDelayString = "#{T(org.apache.commons.lang3.RandomUtils).nextLong(0, ${security.plain_text_credentials_check.tick_ms:3600000}L)}",
            fixedDelayString = "${security.plain_text_credentials_check.tick_ms:3600000}")
    public void scheduledCheck() {
        if (!partitionService.isSystemTenantPartitionMine(ServiceType.TB_CORE)) {
            return;
        }
        try (Connection lockConnection = dataSource.getConnection()) {
            lockConnection.setAutoCommit(true); // session-level lock, no open transaction while the check runs
            if (!tryLock(lockConnection)) {
                log.debug("Plain-text credentials check is already running on another node");
                return;
            }
            try {
                long now = System.currentTimeMillis();
                if (now - getLastRunTs() >= intervalMs) {
                    queueAll();
                    saveLastRunTs(now);
                }
            } finally {
                unlock(lockConnection);
            }
        } catch (Exception e) {
            log.warn("Plain-text credentials check failed", e);
        }
    }

    void queueAll() {
        long startTs = System.currentTimeMillis();
        int queued = 0;
        for (TenantId tenantId : new KeysetIterable<>(tenantService::findTenantIdsAfter, batchCount)) {
            if (queue(tenantId)) {
                queued++;
            }
        }
        if (queue(TenantId.SYS_TENANT_ID)) {
            queued++;
        }
        log.info("Plain-text credentials check queued for {} tenant(s) in {} ms", queued, System.currentTimeMillis() - startTs);
    }

    /** @return true when the tenant has an enabled rule and its check was queued */
    private boolean queue(TenantId tenantId) {
        if (!plainTextCredentialsService.isRuleEnabledInDb(tenantId)) {
            return false;
        }
        housekeeperClient.submitTask(HousekeeperTask.checkPlainTextCredentials(tenantId));
        return true;
    }

    long getLastRunTs() {
        AdminSettings state = adminSettingsService.findAdminSettingsByTenantIdAndKey(TenantId.SYS_TENANT_ID, STATE_SETTINGS_KEY);
        return state != null && state.getJsonValue() != null ? state.getJsonValue().path("lastRunTs").asLong(0) : 0;
    }

    void saveLastRunTs(long ts) {
        AdminSettings state = adminSettingsService.findAdminSettingsByTenantIdAndKey(TenantId.SYS_TENANT_ID, STATE_SETTINGS_KEY);
        if (state == null) {
            state = new AdminSettings();
            state.setTenantId(TenantId.SYS_TENANT_ID);
            state.setKey(STATE_SETTINGS_KEY);
        }
        state.setJsonValue(JacksonUtil.newObjectNode().put("lastRunTs", ts));
        adminSettingsService.saveAdminSettings(TenantId.SYS_TENANT_ID, state);
    }

    private static boolean tryLock(Connection connection) throws Exception {
        try (PreparedStatement ps = connection.prepareStatement("SELECT pg_try_advisory_lock(?)")) {
            ps.setLong(1, ADVISORY_LOCK_KEY);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }

    /**
     * Releases the session-level lock. If the release is not confirmed, the connection is closed for good instead of
     * going back to the pool: ending the database session releases the lock, so it can never stay held.
     */
    private static void unlock(Connection connection) {
        boolean released = false;
        try (PreparedStatement ps = connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
            ps.setLong(1, ADVISORY_LOCK_KEY);
            try (ResultSet rs = ps.executeQuery()) {
                released = rs.next() && rs.getBoolean(1);
            }
        } catch (Exception e) {
            log.warn("Failed to release the plain-text credentials check lock", e);
        }
        if (!released) {
            log.warn("Plain-text credentials check lock was not released, closing the database connection");
            try {
                connection.abort(Runnable::run);
            } catch (Exception e) {
                log.warn("Failed to close the database connection", e);
            }
        }
    }

}
