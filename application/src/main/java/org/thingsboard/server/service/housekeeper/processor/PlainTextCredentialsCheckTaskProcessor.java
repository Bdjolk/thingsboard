// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.service.housekeeper.processor;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.thingsboard.server.common.data.housekeeper.HousekeeperTask;
import org.thingsboard.server.common.data.housekeeper.HousekeeperTaskType;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.notification.rule.trigger.PlainTextCredentialsTrigger;
import org.thingsboard.server.common.data.secret.PlainTextCredentialFinding;
import org.thingsboard.server.common.msg.notification.NotificationRuleProcessor;
import org.thingsboard.server.service.secret.plaintext.PlainTextCredentialsService;

import java.util.List;

/**
 * Runs the plain-text credentials check for one tenant (or for the system settings): one task per tenant, queued
 * by {@code CredentialScanService}. A failure is not caught here: the housekeeper retries the task and reports it
 * as failed after the last attempt.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PlainTextCredentialsCheckTaskProcessor extends HousekeeperTaskProcessor<HousekeeperTask> {

    private final PlainTextCredentialsService plainTextCredentialsService;
    private final NotificationRuleProcessor notificationRuleProcessor;

    @Value("${security.plain_text_credentials_check.enabled:false}")
    private boolean enabled;
    @Value("${security.plain_text_credentials_check.notification.max_rows:10}")
    private int maxRows;

    @Override
    public void process(HousekeeperTask task) {
        if (enabled) { // the check was switched off while the task was waiting in the queue
            checkTenant(task.getTenantId());
        }
    }

    /** @return true when the tenant has an enabled rule and was checked */
    public boolean checkTenant(TenantId tenantId) {
        if (!plainTextCredentialsService.isRuleEnabledInDb(tenantId)) {
            return false;
        }
        List<PlainTextCredentialFinding> findings = plainTextCredentialsService.check(tenantId);
        log.debug("[{}] Plain-text credentials check: {} finding(s)", tenantId, findings.size());
        if (!findings.isEmpty()) {
            notificationRuleProcessor.process(PlainTextCredentialsTrigger.builder()
                    .tenantId(tenantId)
                    .count(findings.size())
                    .findings(List.copyOf(findings.subList(0, Math.min(Math.max(maxRows, 0), findings.size()))))
                    .build());
        }
        return true;
    }

    @Override
    public HousekeeperTaskType getTaskType() {
        return HousekeeperTaskType.CHECK_PLAIN_TEXT_CREDENTIALS;
    }

}
