<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import { ApiError } from '../../../lib/api';
	import { fetchSession, logout, type AdminSummary } from '../../../lib/auth';
	import {
		createAdmin,
		createDomain,
		createMailbox,
		deleteMailbox,
		fetchAdmins,
		fetchAuditLogs,
		fetchDomains,
		fetchMailboxes,
		fetchOverview,
		updateMailbox,
		type AdminListItem,
		type AuditLogItem,
		type Domain,
		type Mailbox,
		type Overview
	} from '../../../lib/admin';

	let admin = $state<AdminSummary | null>(null);
	let overview = $state<Overview | null>(null);
	let admins = $state<AdminListItem[]>([]);
	let domains = $state<Domain[]>([]);
	let domainsError = $state('');
	let newDomain = $state('');
	let creatingDomain = $state(false);
	let domainFormError = $state('');
	let domainFormSuccess = $state('');
	let copiedDomainId = $state<string | null>(null);

	let mailboxes = $state<Mailbox[]>([]);
	let mailboxesError = $state('');
	let newMailboxName = $state('');
	let newMailboxDomainId = $state('');
	let newMailboxDescription = $state('');
	let newMailboxPassword = $state('');
	let newMailboxQuota = $state('1024');
	let creatingMailbox = $state(false);
	let mailboxFormError = $state('');
	let mailboxFormSuccess = $state('');
	let managedMailboxId = $state<string | null>(null);
	let managePassword = $state('');
	let manageQuota = $state('');
	let mailboxActionBusy = $state<'password' | 'quota' | 'status' | 'delete' | null>(null);
	let mailboxActionError = $state('');
	let mailboxActionSuccess = $state('');
	let pendingDeleteId = $state<string | null>(null);

	let auditLogs = $state<AuditLogItem[]>([]);
	let auditTotal = $state(0);
	let loading = $state(true);
	let dashboardLoading = $state(false);
	let loadError = $state('');
	let actionError = $state('');
	let actionInProgress = $state<'current' | 'all' | null>(null);

	let formOpen = $state(false);
	let newName = $state('');
	let newEmail = $state('');
	let newPassword = $state('');
	let newRole = $state<'admin' | 'superadmin'>('admin');
	let creating = $state(false);
	let formError = $state('');
	let formSuccess = $state('');

	const isSuperadmin = $derived(admin?.role === 'superadmin');

	onMount(() => {
		void initialise();
	});

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	async function initialise() {
		loading = true;
		loadError = '';
		try {
			const session = await fetchSession();
			if (!session.authenticated) {
				await goto('/login', { replaceState: true });
				return;
			}
			if (!session.verified) {
				await goto('/login/totp', { replaceState: true });
				return;
			}
			admin = session.admin;
			await refreshDashboard();
		} catch (error) {
			loadError = messageFor(error);
		} finally {
			loading = false;
		}
	}

	async function refreshDashboard() {
		if (!admin) return;
		dashboardLoading = true;
		actionError = '';
		try {
			const [nextOverview, nextAudit, nextAdmins] = await Promise.all([
				fetchOverview(),
				fetchAuditLogs(12, 0),
				admin.role === 'superadmin' ? fetchAdmins() : Promise.resolve({ items: [] })
			]);
			overview = nextOverview;
			auditLogs = nextAudit.items;
			auditTotal = nextAudit.total;
			admins = nextAdmins.items;

			if (nextOverview.stalwart_configured) {
				try {
					domains = (await fetchDomains()).items;
					domainsError = '';
				} catch (error) {
					domains = [];
					domainsError = messageFor(error);
				}

				if (domains.length > 0 && !domains.some((domain) => domain.id === newMailboxDomainId)) {
					newMailboxDomainId = domains[0].id;
				}

				try {
					mailboxes = (await fetchMailboxes()).items;
					mailboxesError = '';
					if (managedMailboxId && !mailboxes.some((mailbox) => mailbox.id === managedMailboxId)) {
						managedMailboxId = null;
					}
				} catch (error) {
					mailboxes = [];
					mailboxesError = messageFor(error);
				}
			} else {
				domains = [];
				domainsError = '';
				mailboxes = [];
				mailboxesError = '';
			}
		} catch (error) {
			actionError = messageFor(error);
		} finally {
			dashboardLoading = false;
		}
	}

	async function handleCreateMailbox(event: SubmitEvent) {
		event.preventDefault();
		mailboxFormError = '';
		mailboxFormSuccess = '';

		if (domains.length === 0) {
			mailboxFormError = 'Add a domain before creating a mailbox.';
			return;
		}
		if (!newMailboxName.trim()) {
			mailboxFormError = 'Enter a mailbox name.';
			return;
		}
		if (!newMailboxDomainId) {
			mailboxFormError = 'Choose a domain for the mailbox.';
			return;
		}
		if (newMailboxPassword.length < 12) {
			mailboxFormError = 'Mailbox password must be at least 12 characters.';
			return;
		}

		const quota = Number.parseInt(newMailboxQuota, 10);
		if (!Number.isFinite(quota) || quota < 1 || quota > 102400) {
			mailboxFormError = 'Quota must be a whole number between 1 and 102400 MB.';
			return;
		}

		creatingMailbox = true;
		try {
			const created = await createMailbox({
				name: newMailboxName,
				domain_id: newMailboxDomainId,
				password: newMailboxPassword,
				description: newMailboxDescription.trim() || undefined,
				quota_mb: quota
			});
			mailboxFormSuccess = `${created.email} was created in Stalwart.`;
			newMailboxName = '';
			newMailboxDescription = '';
			newMailboxPassword = '';
			await refreshDashboard();
		} catch (error) {
			mailboxFormError = messageFor(error);
		} finally {
			creatingMailbox = false;
		}
	}

	async function copyDomainRecords(domain: Domain) {
		if (!domain.dns_zone_file) return;
		try {
			await navigator.clipboard.writeText(domain.dns_zone_file);
			copiedDomainId = domain.id;
		} catch {
			copiedDomainId = null;
		}
	}

	function toggleManageMailbox(mailbox: Mailbox) {
		if (managedMailboxId === mailbox.id) {
			managedMailboxId = null;
			return;
		}
		managedMailboxId = mailbox.id;
		managePassword = '';
		manageQuota = String(
			mailbox.max_disk_quota ? Math.round(mailbox.max_disk_quota / (1024 * 1024)) : 1024
		);
		mailboxActionError = '';
		mailboxActionSuccess = '';
		pendingDeleteId = null;
	}

	async function resetMailboxPassword(event: SubmitEvent, mailbox: Mailbox) {
		event.preventDefault();
		mailboxActionError = '';
		mailboxActionSuccess = '';
		if (managePassword.length < 12) {
			mailboxActionError = 'Password must be at least 12 characters.';
			return;
		}

		mailboxActionBusy = 'password';
		try {
			await updateMailbox(mailbox.id, { password: managePassword });
			managePassword = '';
			mailboxActionSuccess = 'Password updated. Mail clients must use the new password.';
			await refreshDashboard();
		} catch (error) {
			mailboxActionError = messageFor(error);
		} finally {
			mailboxActionBusy = null;
		}
	}

	async function updateMailboxQuota(event: SubmitEvent, mailbox: Mailbox) {
		event.preventDefault();
		mailboxActionError = '';
		mailboxActionSuccess = '';

		const quota = Number.parseInt(manageQuota, 10);
		if (!Number.isFinite(quota) || quota < 1 || quota > 102400) {
			mailboxActionError = 'Quota must be a whole number between 1 and 102400 MB.';
			return;
		}

		mailboxActionBusy = 'quota';
		try {
			await updateMailbox(mailbox.id, { quota_mb: quota });
			mailboxActionSuccess = `Quota updated to ${quota} MB.`;
			await refreshDashboard();
		} catch (error) {
			mailboxActionError = messageFor(error);
		} finally {
			mailboxActionBusy = null;
		}
	}

	async function toggleMailboxActive(mailbox: Mailbox) {
		mailboxActionError = '';
		mailboxActionSuccess = '';
		mailboxActionBusy = 'status';
		try {
			await updateMailbox(mailbox.id, { active: !mailbox.active });
			mailboxActionSuccess = mailbox.active
				? 'Mailbox suspended. Sign-in, receiving, and sending are disabled.'
				: 'Mailbox activated.';
			await refreshDashboard();
		} catch (error) {
			mailboxActionError = messageFor(error);
		} finally {
			mailboxActionBusy = null;
		}
	}

	async function confirmDeleteMailbox(mailbox: Mailbox) {
		if (pendingDeleteId !== mailbox.id) {
			pendingDeleteId = mailbox.id;
			return;
		}

		mailboxActionError = '';
		mailboxActionSuccess = '';
		mailboxActionBusy = 'delete';
		try {
			await deleteMailbox(mailbox.id);
			managedMailboxId = null;
			pendingDeleteId = null;
			mailboxActionSuccess = `${mailbox.email} was deleted from Stalwart.`;
			await refreshDashboard();
		} catch (error) {
			mailboxActionError = messageFor(error);
		} finally {
			mailboxActionBusy = null;
		}
	}

	async function handleCreateDomain(event: SubmitEvent) {
		event.preventDefault();
		domainFormError = '';
		domainFormSuccess = '';

		if (!newDomain.trim()) {
			domainFormError = 'Enter a domain name.';
			return;
		}

		creatingDomain = true;
		try {
			const created = await createDomain(newDomain);
			domainFormSuccess = `${created.name} was created in Stalwart.`;
			newDomain = '';
			await refreshDashboard();
		} catch (error) {
			domainFormError = messageFor(error);
		} finally {
			creatingDomain = false;
		}
	}

	async function handleLogout(scope: 'current' | 'all') {
		actionError = '';
		actionInProgress = scope;
		try {
			await logout(scope);
			await goto('/login', { replaceState: true });
		} catch (error) {
			actionError = messageFor(error);
		} finally {
			actionInProgress = null;
		}
	}

	function toggleAddForm() {
		formOpen = !formOpen;
		formError = '';
		formSuccess = '';
	}

	async function handleCreateAdmin(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		formSuccess = '';

		if (!newName.trim()) {
			formError = 'Enter the administrator name.';
			return;
		}
		if (newPassword.length < 12) {
			formError = 'Password must be at least 12 characters.';
			return;
		}

		creating = true;
		try {
			const created = await createAdmin({
				name: newName,
				email: newEmail,
				password: newPassword,
				role: newRole
			});
			formSuccess = `${created.email} was added as ${created.role}. They must enroll two-factor authentication at first sign-in.`;
			newName = '';
			newEmail = '';
			newPassword = '';
			newRole = 'admin';
			await refreshDashboard();
		} catch (error) {
			formError = messageFor(error);
		} finally {
			creating = false;
		}
	}

	const actionLabels: Record<string, string> = {
		'setup.completed': 'Initial administrator created',
		'auth.password_accepted': 'Password accepted',
		'auth.login_succeeded': 'Signed in',
		'auth.login_failed': 'Sign-in failed',
		'auth.totp_enabled': 'Two-factor authentication enabled',
		'auth.totp_failed': 'TOTP verification failed',
		'auth.recovery_code_failed': 'Recovery code failed',
		'auth.logout': 'Signed out',
		'auth.logout_all': 'Signed out of all sessions',
		'admin.created': 'Administrator created',
		'domain.created': 'Domain created',
		'mailbox.created': 'Mailbox created',
		'mailbox.updated': 'Mailbox updated',
		'mailbox.deleted': 'Mailbox deleted'
	};

	function actionLabel(action: string): string {
		return actionLabels[action] ?? action;
	}

	function actorLabel(entry: AuditLogItem): string {
		if (entry.actor_type === 'admin') {
			const match = admins.find((item) => item.id === entry.actor_id);
			return match ? match.email : `Administrator #${entry.actor_id}`;
		}
		if (entry.actor_type === 'setup') return 'Initial setup';
		if (entry.actor_type === 'system') return 'Dmail';
		return 'Unauthenticated';
	}

	function domainName(domainId: string): string {
		return domains.find((domain) => domain.id === domainId)?.name ?? domainId;
	}

	function formatBytes(bytes: number | null): string {
		if (bytes === null) return 'Unlimited';
		if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
		if (bytes < 1024 * 1024 * 1024) {
			const megabytes = bytes / (1024 * 1024);
			return `${Number.isInteger(megabytes) ? megabytes : megabytes.toFixed(1)} MB`;
		}
		return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
	}

	function formatDate(value: string | null): string {
		if (!value) return 'Never';
		const date = new Date(value);
		if (Number.isNaN(date.getTime())) return value;
		return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(
			date
		);
	}

	const inputClass =
		'mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500';
	const labelClass = 'block text-sm font-medium text-slate-700 dark:text-slate-200';
	const primaryButtonClass =
		'inline-flex items-center justify-center rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-900';
	const secondaryButtonClass =
		'inline-flex items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
	const cardClass =
		'rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/60';
</script>

<svelte:head>
	<title>Admin — Dmail</title>
</svelte:head>

<div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
	<header class="border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70">
		<div class="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-4">
			<a
				href="/admin"
				class="flex items-center gap-3 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
			>
				<img src={dmailMark} alt="" class="h-9 w-9" width="36" height="36" />
				<span class="text-lg font-bold tracking-tight">Dmail</span>
				<span
					class="rounded-full bg-blue-600/10 px-2.5 py-1 text-xs font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200"
				>
					Admin
				</span>
			</a>
			{#if admin}
				<div class="flex items-center gap-3">
					<span class="hidden text-sm text-slate-600 sm:inline dark:text-slate-300">{admin.email}</span>
					<button
						type="button"
						class="{secondaryButtonClass} px-3 py-2 text-xs"
						disabled={actionInProgress !== null}
						onclick={() => void handleLogout('current')}
					>
						{actionInProgress === 'current' ? 'Signing out…' : 'Sign out'}
					</button>
				</div>
			{/if}
		</div>
	</header>

	<main class="mx-auto max-w-6xl px-6 py-10">
		{#if loading}
			<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Loading admin session…</p>
		{:else if loadError}
			<div
				role="alert"
				class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
			>
				{loadError}
			</div>
			<button type="button" class="{secondaryButtonClass} mt-4" onclick={() => void initialise()}>
				Try again
			</button>
		{:else if admin}
			<div class="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
				<div class="max-w-2xl">
					<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">
						Admin console
					</p>
					<h1 class="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white">
						Welcome, {admin.name}
					</h1>
					<p class="mt-3 leading-7 text-slate-600 dark:text-slate-300">
						Signed in as a {admin.role} with verified two-factor authentication. This is the
						foundation of the admin console; mail-server management is added in the next milestones.
					</p>
				</div>
				{#if dashboardLoading}
					<span class="text-xs text-slate-500 dark:text-slate-400" role="status">Refreshing data…</span>
				{/if}
			</div>

			{#if actionError}
				<div
					role="alert"
					class="mt-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{actionError}
				</div>
			{/if}

			<div class="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
				<div class={cardClass}>
					<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Dmail version</p>
					<p class="mt-2 text-2xl font-bold tracking-tight">{overview?.version ?? '—'}</p>
					<p class="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
						build {overview?.build_commit?.slice(0, 12) ?? 'dev'}
					</p>
				</div>
				<div class={cardClass}>
					<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Stalwart engine</p>
					<p class="mt-2 text-2xl font-bold tracking-tight">
						{overview?.stalwart_configured ? 'Configured' : 'Not configured'}
					</p>
					<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
						{overview?.stalwart_configured
							? 'Management API settings present'
							: 'Set DMAIL_STALWART_URL and token'}
					</p>
				</div>
				<div class={cardClass}>
					<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Administrators</p>
					<p class="mt-2 text-2xl font-bold tracking-tight">{overview?.admin_count ?? '—'}</p>
					<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
						{overview ? `${overview.active_admin_count} active` : 'Loading…'}
					</p>
				</div>
				<div class={cardClass}>
					<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Audit events</p>
					<p class="mt-2 text-2xl font-bold tracking-tight">{overview?.audit_event_count ?? '—'}</p>
					<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">Recorded security activity</p>
				</div>
			</div>

			<section class="{cardClass} mt-5">
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Domains</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Domains are stored in Stalwart and managed through its JMAP API.
						</p>
					</div>
					<button
						type="button"
						class="{secondaryButtonClass} px-3 py-2 text-xs"
						disabled={dashboardLoading}
						onclick={() => void refreshDashboard()}
					>
						Refresh
					</button>
				</div>

				{#if overview && !overview.stalwart_configured}
					<div
						role="status"
						class="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
					>
						Stalwart is not configured yet. Set
						<code class="font-mono text-xs">DMAIL_STALWART_URL</code> and
						<code class="font-mono text-xs">DMAIL_STALWART_TOKEN</code> on the Dmail server to
						manage domains here.
					</div>
				{:else if domainsError}
					<div
						role="alert"
						class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
					>
						{domainsError}
					</div>
				{:else}
					{#if domainFormError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{domainFormError}
						</div>
					{/if}
					{#if domainFormSuccess}
						<div
							role="status"
							class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
						>
							{domainFormSuccess}
						</div>
					{/if}

					<form
						class="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
						onsubmit={handleCreateDomain}
						novalidate
					>
						<div class="flex-1">
							<label for="new-domain" class={labelClass}>Add a domain</label>
							<input
								id="new-domain"
								name="domain"
								type="text"
								autocomplete="off"
								autocapitalize="none"
								spellcheck="false"
								placeholder="example.com"
								bind:value={newDomain}
								disabled={creatingDomain}
								class={inputClass}
							/>
						</div>
						<button type="submit" class="{primaryButtonClass} shrink-0" disabled={creatingDomain}>
							{creatingDomain ? 'Adding…' : 'Add domain'}
						</button>
					</form>

					{#if domains.length === 0}
						<p class="mt-5 text-sm text-slate-600 dark:text-slate-300">
							No domains yet. Add your first domain above.
						</p>
					{:else}
						<div class="mt-5 overflow-x-auto">
							<table class="min-w-full text-left text-sm">
								<thead class="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:text-slate-400">
									<tr>
										<th scope="col" class="px-3 py-2 font-semibold">Domain</th>
										<th scope="col" class="px-3 py-2 font-semibold">Status</th>
										<th scope="col" class="px-3 py-2 font-semibold">Aliases</th>
										<th scope="col" class="px-3 py-2 font-semibold">Created</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
									{#each domains as domain (domain.id)}
										<tr>
											<td class="px-3 py-3 align-top">
												<p class="font-medium text-slate-900 dark:text-slate-100">{domain.name}</p>
												{#if domain.dns_zone_file}
													<details class="mt-1">
														<summary
															class="cursor-pointer text-xs font-semibold text-blue-700 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-300"
														>
															DNS records
														</summary>
														<div class="mt-2 max-w-xl">
															<pre
																class="overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-5 text-slate-200">{domain.dns_zone_file}</pre>
															<button
																type="button"
																class="mt-2 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
																onclick={() => void copyDomainRecords(domain)}
															>
																{copiedDomainId === domain.id ? 'Copied' : 'Copy DNS records'}
															</button>
														</div>
													</details>
												{/if}
											</td>
											<td class="px-3 py-3">
												<span
													class={domain.enabled
														? 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300'
														: 'rounded-full bg-slate-500/10 px-2.5 py-1 text-xs font-semibold text-slate-700 dark:text-slate-300'}
												>
													{domain.enabled ? 'Enabled' : 'Disabled'}
												</span>
											</td>
											<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
												{domain.aliases.length}
											</td>
											<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
												{formatDate(domain.created_at)}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				{/if}
			</section>

			{#if overview?.stalwart_configured}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Mailboxes</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							User mailboxes are stored in Stalwart. Administrator accounts are not listed here.
						</p>
					</div>

					{#if mailboxesError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{mailboxesError}
						</div>
					{:else}
						{#if mailboxFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{mailboxFormError}
							</div>
						{/if}
						{#if mailboxFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{mailboxFormSuccess}
							</div>
						{/if}
						{#if mailboxActionError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{mailboxActionError}
							</div>
						{/if}
						{#if mailboxActionSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{mailboxActionSuccess}
							</div>
						{/if}

						<form
							class="mt-4 grid gap-4 rounded-2xl border border-slate-200 bg-slate-50 p-5 sm:grid-cols-2 lg:grid-cols-3 dark:border-slate-700 dark:bg-slate-950/40"
							onsubmit={handleCreateMailbox}
							novalidate
						>
							<div>
								<label for="new-mailbox-name" class={labelClass}>Mailbox name</label>
								<input
									id="new-mailbox-name"
									name="mailbox-name"
									type="text"
									autocomplete="off"
									autocapitalize="none"
									spellcheck="false"
									placeholder="alice"
									bind:value={newMailboxName}
									class={inputClass}
									disabled={creatingMailbox}
								/>
								<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
									The local part before @, for example alice.
								</p>
							</div>
							<div>
								<label for="new-mailbox-domain" class={labelClass}>Domain</label>
								<select
									id="new-mailbox-domain"
									name="mailbox-domain"
									bind:value={newMailboxDomainId}
									class={inputClass}
									disabled={creatingMailbox || domains.length === 0}
								>
									{#if domains.length === 0}
										<option value="">No domains available</option>
									{:else}
										{#each domains as domain (domain.id)}
											<option value={domain.id}>{domain.name}</option>
										{/each}
									{/if}
								</select>
							</div>
							<div>
								<label for="new-mailbox-display" class={labelClass}>Display name (optional)</label>
								<input
									id="new-mailbox-display"
									name="mailbox-display"
									type="text"
									autocomplete="off"
									maxlength="200"
									placeholder="Alice Doe"
									bind:value={newMailboxDescription}
									class={inputClass}
									disabled={creatingMailbox}
								/>
							</div>
							<div>
								<label for="new-mailbox-password" class={labelClass}>Password</label>
								<input
									id="new-mailbox-password"
									name="mailbox-password"
									type="password"
									autocomplete="new-password"
									placeholder="At least 12 characters"
									bind:value={newMailboxPassword}
									class={inputClass}
									disabled={creatingMailbox}
								/>
							</div>
							<div>
								<label for="new-mailbox-quota" class={labelClass}>Quota (MB)</label>
								<input
									id="new-mailbox-quota"
									name="mailbox-quota"
									type="number"
									min="1"
									max="102400"
									step="1"
									bind:value={newMailboxQuota}
									class={inputClass}
									disabled={creatingMailbox}
								/>
							</div>
							<div class="flex items-end">
								<button
									type="submit"
									class="{primaryButtonClass} w-full"
									disabled={creatingMailbox || domains.length === 0}
								>
									{creatingMailbox ? 'Creating…' : 'Add mailbox'}
								</button>
							</div>
							{#if domains.length === 0}
								<p class="text-xs text-amber-700 sm:col-span-2 lg:col-span-3 dark:text-amber-300">
									Add a domain before creating a mailbox.
								</p>
							{/if}
						</form>

						{#if mailboxes.length === 0}
							<p class="mt-5 text-sm text-slate-600 dark:text-slate-300">
								No mailboxes yet. Add your first mailbox above.
							</p>
						{:else}
							<div class="mt-5 overflow-x-auto">
								<table class="min-w-full text-left text-sm">
									<thead class="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:text-slate-400">
										<tr>
											<th scope="col" class="px-3 py-2 font-semibold">Mailbox</th>
											<th scope="col" class="px-3 py-2 font-semibold">Domain</th>
											<th scope="col" class="px-3 py-2 font-semibold">Status</th>
											<th scope="col" class="px-3 py-2 font-semibold">Storage</th>
											<th scope="col" class="px-3 py-2 font-semibold">Created</th>
											<th scope="col" class="px-3 py-2 text-right font-semibold">Actions</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
										{#each mailboxes as mailbox (mailbox.id)}
											<tr>
												<td class="px-3 py-3">
													<p class="font-medium text-slate-900 dark:text-slate-100">{mailbox.email}</p>
													{#if mailbox.description}
														<p class="text-xs text-slate-500 dark:text-slate-400">{mailbox.description}</p>
													{/if}
												</td>
												<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
													{domainName(mailbox.domain_id)}
												</td>
												<td class="px-3 py-3">
													<span
														class={mailbox.active
															? 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300'
															: 'rounded-full bg-red-500/10 px-2.5 py-1 text-xs font-semibold text-red-700 dark:text-red-300'}
													>
														{mailbox.active ? 'Active' : 'Suspended'}
													</span>
												</td>
												<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
													{formatBytes(mailbox.used_disk_quota)} / {formatBytes(mailbox.max_disk_quota)}
												</td>
												<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
													{formatDate(mailbox.created_at)}
												</td>
												<td class="px-3 py-3 text-right">
													<button
														type="button"
														class="{secondaryButtonClass} px-3 py-1.5 text-xs"
														aria-expanded={managedMailboxId === mailbox.id}
														onclick={() => toggleManageMailbox(mailbox)}
													>
														{managedMailboxId === mailbox.id ? 'Close' : 'Manage'}
													</button>
												</td>
											</tr>
											{#if managedMailboxId === mailbox.id}
												<tr class="bg-slate-50 dark:bg-slate-950/40">
													<td colspan="6" class="px-4 py-5">
														<div class="grid gap-5 lg:grid-cols-2">
															<form
																class="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-700 dark:bg-slate-900/60"
																onsubmit={(event) => void resetMailboxPassword(event, mailbox)}
																novalidate
															>
																<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">
																	Reset password
																</h3>
																<label for="manage-password-{mailbox.id}" class="{labelClass} mt-3">
																	New password
																</label>
																<input
																	id="manage-password-{mailbox.id}"
																	type="password"
																	autocomplete="new-password"
																	placeholder="At least 12 characters"
																	bind:value={managePassword}
																	class={inputClass}
																	disabled={mailboxActionBusy !== null}
																/>
																<button
																	type="submit"
																	class="{primaryButtonClass} mt-3 px-4 py-2 text-xs"
																	disabled={mailboxActionBusy !== null}
																>
																	{mailboxActionBusy === 'password' ? 'Updating…' : 'Reset password'}
																</button>
															</form>

															<form
																class="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-700 dark:bg-slate-900/60"
																onsubmit={(event) => void updateMailboxQuota(event, mailbox)}
																novalidate
															>
																<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">
																	Mailbox quota
																</h3>
																<label for="manage-quota-{mailbox.id}" class="{labelClass} mt-3">
																	Quota (MB)
																</label>
																<input
																	id="manage-quota-{mailbox.id}"
																	type="number"
																	min="1"
																	max="102400"
																	step="1"
																	bind:value={manageQuota}
																	class={inputClass}
																	disabled={mailboxActionBusy !== null}
																/>
																<button
																	type="submit"
																	class="{primaryButtonClass} mt-3 px-4 py-2 text-xs"
																	disabled={mailboxActionBusy !== null}
																>
																	{mailboxActionBusy === 'quota' ? 'Updating…' : 'Update quota'}
																</button>
															</form>
														</div>

														<div class="mt-4 flex flex-wrap items-center gap-3 border-t border-slate-200 pt-4 dark:border-slate-700">
															<button
																type="button"
																class="{secondaryButtonClass} px-4 py-2 text-xs"
																disabled={mailboxActionBusy !== null}
																onclick={() => void toggleMailboxActive(mailbox)}
															>
																{mailboxActionBusy === 'status'
																	? 'Updating…'
																	: mailbox.active
																		? 'Suspend mailbox'
																		: 'Activate mailbox'}
															</button>

															{#if pendingDeleteId === mailbox.id}
																<button
																	type="button"
																	class="inline-flex items-center justify-center rounded-xl border border-red-600 bg-red-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-red-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-950"
																	disabled={mailboxActionBusy !== null}
																	onclick={() => void confirmDeleteMailbox(mailbox)}
																>
																	{mailboxActionBusy === 'delete' ? 'Deleting…' : 'Confirm delete'}
																</button>
																<button
																	type="button"
																	class="{secondaryButtonClass} px-4 py-2 text-xs"
																	disabled={mailboxActionBusy !== null}
																	onclick={() => (pendingDeleteId = null)}
																>
																	Cancel
																</button>
															{:else}
																<button
																	type="button"
																	class="inline-flex items-center justify-center rounded-xl border border-red-300 px-4 py-2 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
																	disabled={mailboxActionBusy !== null}
																	onclick={() => void confirmDeleteMailbox(mailbox)}
																>
																	Delete mailbox
																</button>
															{/if}
														</div>

														{#if pendingDeleteId === mailbox.id}
															<p class="mt-2 text-xs text-red-700 dark:text-red-300">
																Deleting removes the account from Stalwart. Its data is queued for
																permanent deletion and cannot be restored from Dmail.
															</p>
														{/if}
													</td>
												</tr>
											{/if}
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					{/if}
				</section>
			{/if}

			<div class="mt-5 grid gap-5 lg:grid-cols-2">
				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Account security</h2>
					<dl class="mt-4 space-y-3 text-sm">
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Administrator</dt>
							<dd class="text-right font-medium">{admin.email}</dd>
						</div>
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Role</dt>
							<dd class="font-medium capitalize">{admin.role}</dd>
						</div>
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Two-factor authentication</dt>
							<dd>
								<span
									class="inline-flex items-center rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-600/20 dark:text-emerald-300"
								>
									Enabled
								</span>
							</dd>
						</div>
					</dl>
					<button
						type="button"
						class="{secondaryButtonClass} mt-6 w-full"
						disabled={actionInProgress !== null}
						onclick={() => void handleLogout('all')}
					>
						{actionInProgress === 'all' ? 'Signing out everywhere…' : 'Sign out of all sessions'}
					</button>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Coming next</h2>
					<ul class="mt-4 space-y-3 text-sm leading-6 text-slate-600 dark:text-slate-300">
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Connect the Stalwart mail engine and show server health
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Manage domains, mailboxes, aliases, and DNS records
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Backups, notifications, and verified automatic updates
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Webmail and self-service for mailbox users
						</li>
					</ul>
				</section>
			</div>

			{#if isSuperadmin}
				<section class="{cardClass} mt-5">
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div>
							<h2 class="text-base font-semibold text-slate-950 dark:text-white">Administrators</h2>
							<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
								Superadmins can add accounts. New administrators enroll TOTP on first sign-in.
							</p>
						</div>
						<button
							type="button"
							class="{primaryButtonClass} px-4 py-2 text-xs"
							onclick={toggleAddForm}
						>
							{formOpen ? 'Close form' : 'Add administrator'}
						</button>
					</div>

					{#if formSuccess}
						<div
							role="status"
							class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
						>
							{formSuccess}
						</div>
					{/if}

					{#if formOpen}
						<form
							class="mt-5 grid gap-4 rounded-2xl border border-slate-200 bg-slate-50 p-5 sm:grid-cols-2 dark:border-slate-700 dark:bg-slate-950/40"
							onsubmit={handleCreateAdmin}
							novalidate
						>
							{#if formError}
								<div
									role="alert"
									class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 sm:col-span-2 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
								>
									{formError}
								</div>
							{/if}
							<div>
								<label for="new-admin-name" class={labelClass}>Name</label>
								<input
									id="new-admin-name"
									type="text"
									autocomplete="off"
									required
									maxlength="100"
									bind:value={newName}
									class={inputClass}
									disabled={creating}
								/>
							</div>
							<div>
								<label for="new-admin-email" class={labelClass}>Email</label>
								<input
									id="new-admin-email"
									type="email"
									autocomplete="off"
									required
									maxlength="254"
									bind:value={newEmail}
									class={inputClass}
									disabled={creating}
								/>
							</div>
							<div>
								<label for="new-admin-password" class={labelClass}>Temporary password</label>
								<input
									id="new-admin-password"
									type="password"
									autocomplete="new-password"
									required
									minlength="12"
									maxlength="128"
									bind:value={newPassword}
									class={inputClass}
									placeholder="At least 12 characters"
									disabled={creating}
								/>
							</div>
							<div>
								<label for="new-admin-role" class={labelClass}>Role</label>
								<select
									id="new-admin-role"
									bind:value={newRole}
									class={inputClass}
									disabled={creating}
								>
									<option value="admin">Admin</option>
									<option value="superadmin">Superadmin</option>
								</select>
							</div>
							<div class="flex flex-wrap gap-3 sm:col-span-2">
								<button type="submit" class={primaryButtonClass} disabled={creating}>
									{creating ? 'Creating…' : 'Create administrator'}
								</button>
								<button
									type="button"
									class={secondaryButtonClass}
									disabled={creating}
									onclick={toggleAddForm}
								>
									Cancel
								</button>
							</div>
						</form>
					{/if}

					<div class="mt-5 overflow-x-auto">
						<table class="min-w-full text-left text-sm">
							<thead class="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:text-slate-400">
								<tr>
									<th scope="col" class="px-3 py-2 font-semibold">Administrator</th>
									<th scope="col" class="px-3 py-2 font-semibold">Role</th>
									<th scope="col" class="px-3 py-2 font-semibold">2FA</th>
									<th scope="col" class="px-3 py-2 font-semibold">Last sign-in</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
								{#each admins as item (item.id)}
									<tr>
										<td class="px-3 py-3">
											<p class="font-medium text-slate-900 dark:text-slate-100">
												{item.name}
												{#if item.id === admin.id}
													<span class="ml-1 text-xs font-normal text-slate-500 dark:text-slate-400">(you)</span>
												{/if}
											</p>
											<p class="text-xs text-slate-500 dark:text-slate-400">{item.email}</p>
										</td>
										<td class="px-3 py-3">
											<span class="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-semibold capitalize text-slate-700 dark:bg-slate-800 dark:text-slate-200">
												{item.role}
											</span>
										</td>
										<td class="px-3 py-3">
											<span
												class={item.totp_enabled
													? 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300'
													: 'rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-semibold text-amber-700 dark:text-amber-300'}
											>
												{item.totp_enabled ? 'Enabled' : 'Pending'}
											</span>
										</td>
										<td class="px-3 py-3 text-slate-600 dark:text-slate-300">
											{formatDate(item.last_login_at)}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</section>
			{/if}

			<section class="{cardClass} mt-5">
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Recent security activity</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Showing the latest {auditLogs.length} of {auditTotal} audit events.
						</p>
					</div>
					<button
						type="button"
						class="{secondaryButtonClass} px-3 py-2 text-xs"
						disabled={dashboardLoading}
						onclick={() => void refreshDashboard()}
					>
						Refresh
					</button>
				</div>
				<ul class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
					{#each auditLogs as entry (entry.id)}
						<li class="flex flex-col gap-1 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
							<div class="min-w-0">
								<p class="text-sm font-medium text-slate-900 dark:text-slate-100">
									{actionLabel(entry.action)}
								</p>
								<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
									{actorLabel(entry)} · {formatDate(entry.created_at)}
								</p>
							</div>
							<span
								class={entry.result === 'success'
									? 'w-fit shrink-0 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300'
									: 'w-fit shrink-0 rounded-full bg-red-500/10 px-2.5 py-1 text-xs font-semibold text-red-700 dark:text-red-300'}
							>
								{entry.result}
							</span>
						</li>
					{/each}
				</ul>
			</section>
		{/if}
	</main>
</div>
