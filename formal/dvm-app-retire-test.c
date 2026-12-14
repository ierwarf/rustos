/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>

#include "../driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-app-retire.h"

/* The Linux DMA-BUF core owns the count in production. This model uses the
 * production mailbox selectors and drives the relay-close/importer-release
 * orders explicitly; it does not simulate Linux or physical GPU DMA. */
struct export {
	struct rustos_dvm_app_retire retirement;
	unsigned int refs;
};

struct mailbox {
	unsigned long long current;
	unsigned long long ack;
	unsigned int relay_closes;
};

static void put(struct export *export, struct mailbox *mailbox)
{
	assert(export->refs > 0);
	if (--export->refs == 0) {
		unsigned long long ack = rustos_dvm_app_final_ack(&export->retirement, mailbox->current);
		if (ack)
			mailbox->ack = ack;
	}
}

static void revoke(struct export *export, struct mailbox *mailbox,
		   unsigned long long sequence)
{
	assert(export->refs > 0 && sequence > mailbox->current);
	enum rustos_dvm_app_revoke_action action =
		rustos_dvm_app_revoke_action_for(&export->retirement, sequence);
	assert(action != RUSTOS_APP_REVOKE_IGNORE);
	export->retirement.sequence = sequence;
	mailbox->current = sequence;
	if (action == RUSTOS_APP_REVOKE_CLOSE_RELAY_FD) {
		++mailbox->relay_closes;
		put(export, mailbox);
	}
}

static void replay_before_final_release(void)
{
	struct mailbox mailbox = {0};
	struct export buffer = { .refs = 3 }; /* relay, mapper, GPU importer */
	revoke(&buffer, &mailbox, 11);
	revoke(&buffer, &mailbox, 12);
	assert(mailbox.relay_closes == 1 && mailbox.ack == 0);
	assert(rustos_dvm_app_revoke_action_for(&buffer.retirement, 11) == RUSTOS_APP_REVOKE_IGNORE);
	put(&buffer, &mailbox);
	assert(mailbox.ack == 0);
	put(&buffer, &mailbox);
	assert(mailbox.ack == 12);
}

static void late_release_cannot_erase_a_newer_reply(void)
{
	struct mailbox mailbox = {0};
	struct export first = { .refs = 2 }, second = { .refs = 1 };
	revoke(&first, &mailbox, 21);
	revoke(&second, &mailbox, 22);
	assert(mailbox.ack == 22 && mailbox.relay_closes == 2);
	put(&first, &mailbox);
	assert(mailbox.ack == 22);
}

int main(void)
{
	assert(rustos_dvm_app_final_ack(&(struct rustos_dvm_app_retire){0}, 0) == 0);
	replay_before_final_release();
	late_release_cannot_erase_a_newer_reply();
	puts("DVM app DMA-BUF retirement: replay and superseded-release witnesses passed");
	return 0;
}
