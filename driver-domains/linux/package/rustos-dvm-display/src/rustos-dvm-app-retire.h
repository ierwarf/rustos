/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RUSTOS_DVM_APP_RETIRE_H
#define RUSTOS_DVM_APP_RETIRE_H

/* All callers hold the export registry mutex. A fresh mailbox request may
 * supersede a revoke from a retired transport epoch. The final DMA-BUF release
 * satisfies the latest request, not the first request to close admission. */
struct rustos_dvm_app_retire {
	unsigned long long sequence;
};

enum rustos_dvm_app_revoke_action {
	RUSTOS_APP_REVOKE_IGNORE,
	RUSTOS_APP_REVOKE_CLOSE_RELAY_FD,
	RUSTOS_APP_REVOKE_RETARGET,
};

static inline enum rustos_dvm_app_revoke_action rustos_dvm_app_revoke_action_for(
	const struct rustos_dvm_app_retire *retirement, unsigned long long sequence)
{
	if (sequence <= retirement->sequence)
		return RUSTOS_APP_REVOKE_IGNORE;
	return retirement->sequence ? RUSTOS_APP_REVOKE_RETARGET : RUSTOS_APP_REVOKE_CLOSE_RELAY_FD;
}

/* Call only after the last DMA-BUF reference has gone. Do not overwrite the
 * one response slot if a newer request for another export was consumed. */
static inline unsigned long long rustos_dvm_app_final_ack(
	const struct rustos_dvm_app_retire *retirement,
	unsigned long long latest_request)
{
	return retirement->sequence == latest_request ? retirement->sequence : 0;
}

#endif
