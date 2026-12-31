<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import QRCode from 'qrcode';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import { ApiError } from '../../lib/api';
	import {
		applyTheme,
		changeMailPassword,
		createMailAppPassword,
		createMailFilter,
		createMailLabel,
		createMailSenderListEntry,
		deleteMailAppPassword,
		deleteMailFilter,
		deleteMailLabel,
		deleteMailSenderListEntry,
		disableMailTotp,
		enableMailTotp,
		fetchMailAccount,
		fetchMailAppPasswords,
		fetchMailFilters,
		fetchMailFolders,
		fetchMailLabels,
		fetchMailPreferences,
		fetchMailSession,
		fetchMailSenderLists,
		fetchMailVacation,
		logoutMailbox,
		setupMailTotp,
		TIMEZONE_OPTIONS,
		updateMailAccount,
		updateMailFilter,
		updateMailPreferences,
		updateMailVacation,
		type CreatedMailAppPassword,
		type MailAccount,
		type MailAppPassword,
		type MailDensity,
		type MailFilter,
		type MailFilterAction,
		type MailFolder,
		type MailLabel,
		type MailSenderListEntry,
		type MailTheme,
		type MailTotpSetupResponse
	} from '../../lib/mail';

	let loading = $state(true);
	let loadError = $state('');
	let account = $state<MailAccount | null>(null);

	let displayName = $state('');
	let profileSaving = $state(false);
	let profileError = $state('');
	let profileSuccess = $state('');

	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let passwordSaving = $state(false);
	let passwordError = $state('');

	let totpSetup = $state<MailTotpSetupResponse | null>(null);
	let totpQrSvg = $state('');
	let totpCode = $state('');
	let totpBusy = $state(false);
	let totpError = $state('');
	let totpSuccess = $state('');
	let recoveryCodes = $state<string[]>([]);
	let recoverySaved = $state(false);
	let secretCopied = $state(false);
	let disableCode = $state('');

	let appPasswords = $state<MailAppPassword[]>([]);
	let appPasswordsError = $state('');
	let appLabel = $state('');
	let appExpiry = $state('0');
	let appCreating = $state(false);
	let appError = $state('');
	let appActionError = $state('');
	let appActionSuccess = $state('');
	let createdApp = $state<CreatedMailAppPassword | null>(null);
	let createdSecretCopied = $state(false);
	let appBusyId = $state<string | null>(null);
	let pendingRevokeId = $state<string | null>(null);

	let prefTheme = $state<MailTheme>('system');
	let prefTimezone = $state('');
	let prefSignature = $state('');
	let prefDensity = $state<MailDensity>('comfortable');
	let prefShortcuts = $state(true);
	let prefGroupThreads = $state(true);
	let prefSaving = $state(false);
	let prefError = $state('');
	let prefSuccess = $state('');

	let folders = $state<MailFolder[]>([]);
	let filters = $state<MailFilter[]>([]);
	let filtersError = $state('');
	let filterFormError = $state('');
	let filterActionError = $state('');
	let filterActionSuccess = $state('');
	let filterName = $state('');
	let filterField = $state<'from' | 'to' | 'subject' | 'body'>('from');
	let filterValue = $state('');
	let filterAction = $state<MailFilterAction>('move');
	let filterTarget = $state('');
	let filterLabelId = $state('');
	let creatingFilter = $state(false);
	let filterBusyId = $state<number | null>(null);
	let pendingDeleteFilterId = $state<number | null>(null);

	let senderListItems = $state<MailSenderListEntry[]>([]);
	let senderListError = $state('');
	let senderListFormError = $state('');
	let senderListSuccess = $state('');
	let newAllowEntry = $state('');
	let newDenyEntry = $state('');
	let senderListBusyId = $state<number | null>(null);
	let addingAllowEntry = $state(false);
	let addingDenyEntry = $state(false);

	let vacationEnabled = $state(false);
	let vacationSubject = $state('');
	let vacationBody = $state('');
	let vacationSaving = $state(false);
	let vacationError = $state('');
	let vacationSuccess = $state('');

	let labels = $state<MailLabel[]>([]);
	let labelName = $state('');
	let labelCreating = $state(false);
	let labelError = $state('');
	let labelActionError = $state('');
	let labelActionSuccess = $state('');
	let labelBusyId = $state<number | null>(null);
	let pendingDeleteLabelId = $state<number | null>(null);

	const quotaPercent = $derived.by(() => {
		if (!account || !account.max_disk_quota) return 0;
		return Math.min(100, (account.used_disk_quota / account.max_disk_quota) * 100);
	});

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
			const session = await fetchMailSession();
			if (!session.authenticated) {
				await goto('/account/login', { replaceState: true });
				return;
			}
			if (!session.verified) {
				await goto('/account/login', { replaceState: true });
				return;
			}
			const [nextAccount, nextPasswords, nextPreferences] = await Promise.all([
				fetchMailAccount(),
				fetchMailAppPasswords(),
				fetchMailPreferences()
			]);
			account = nextAccount;
			displayName = nextAccount.display_name ?? '';
			appPasswords = nextPasswords.items;
			appPasswordsError = '';
			prefTheme = nextPreferences.theme;
			prefTimezone = nextPreferences.timezone ?? '';
			prefSignature = nextPreferences.signature ?? '';
			prefDensity = nextPreferences.density;
			prefShortcuts = nextPreferences.keyboard_shortcuts;
			prefGroupThreads = nextPreferences.group_threads;
			applyTheme(nextPreferences.theme);
			try {
				const [nextFolders, nextFilters, nextVacation, nextLabels, nextSenderLists] =
					await Promise.all([
						fetchMailFolders(),
						fetchMailFilters(),
						fetchMailVacation(),
						fetchMailLabels(),
						fetchMailSenderLists()
					]);
				folders = nextFolders.items;
				filters = nextFilters.items;
				labels = nextLabels.items;
				senderListItems = nextSenderLists.items;
				senderListError = '';
				filtersError = '';
				if (!filterTarget || !folders.some((folder) => folder.name === filterTarget)) {
					filterTarget =
						folders.find((folder) => folder.role !== 'inbox')?.name ??
						folders[0]?.name ??
						'';
				}
				vacationEnabled = nextVacation.enabled;
				vacationSubject = nextVacation.subject ?? '';
				vacationBody = nextVacation.text_body ?? '';
			} catch (error) {
				filtersError = messageFor(error);
			}
		} catch (error) {
			loadError = messageFor(error);
		} finally {
			loading = false;
		}
	}

	async function refreshAccount() {
		account = await fetchMailAccount();
	}

	async function refreshAppPasswords() {
		try {
			appPasswords = (await fetchMailAppPasswords()).items;
			appPasswordsError = '';
		} catch (error) {
			appPasswordsError = messageFor(error);
		}
	}

	async function handleLogout() {
		try {
			await logoutMailbox();
		} catch {
			// The session may already be expired.
		}
		await goto('/account/login', { replaceState: true });
	}

	async function handleSaveProfile(event: SubmitEvent) {
		event.preventDefault();
		profileError = '';
		profileSuccess = '';
		profileSaving = true;
		try {
			account = await updateMailAccount(displayName);
			displayName = account.display_name ?? '';
			profileSuccess = 'Display name saved.';
		} catch (error) {
			profileError = messageFor(error);
		} finally {
			profileSaving = false;
		}
	}

	async function handleCreateLabel(event: SubmitEvent) {
		event.preventDefault();
		labelError = '';
		labelActionError = '';
		labelActionSuccess = '';
		if (!labelName.trim()) {
			labelError = 'Enter a label name.';
			return;
		}
		labelCreating = true;
		try {
			const created = await createMailLabel({ name: labelName.trim() });
			labels = [...labels, created];
			labelName = '';
			labelActionSuccess = 'Label created and available in webmail.';
		} catch (error) {
			labelError = messageFor(error);
		} finally {
			labelCreating = false;
		}
	}

	async function handleDeleteLabel(label: MailLabel) {
		if (pendingDeleteLabelId !== label.id) {
			pendingDeleteLabelId = label.id;
			return;
		}
		labelActionError = '';
		labelActionSuccess = '';
		labelBusyId = label.id;
		try {
			await deleteMailLabel(label.id);
			pendingDeleteLabelId = null;
			labels = labels.filter((item) => item.id !== label.id);
			labelActionSuccess = `Label “${label.name}” deleted.`;
		} catch (error) {
			labelActionError = messageFor(error);
		} finally {
			labelBusyId = null;
		}
	}

	async function handleCreateFilter(event: SubmitEvent) {
		event.preventDefault();
		filterFormError = '';
		filterActionError = '';
		filterActionSuccess = '';
		if (!filterValue.trim()) {
			filterFormError = 'Enter the text to match.';
			return;
		}
		if (filterAction === 'move' && !filterTarget) {
			filterFormError = 'Choose a destination folder.';
			return;
		}
		if (filterAction === 'label' && !filterLabelId) {
			filterFormError = 'Choose a label.';
			return;
		}
		creatingFilter = true;
		try {
			const condition = filterValue.trim();
			const created = await createMailFilter({
				name: filterName.trim() || undefined,
				action: filterAction,
				from_contains: filterField === 'from' ? condition : undefined,
				to_contains: filterField === 'to' ? condition : undefined,
				subject_contains: filterField === 'subject' ? condition : undefined,
				body_contains: filterField === 'body' ? condition : undefined,
				target_mailbox: filterAction === 'move' ? filterTarget : undefined,
				target_label_id: filterAction === 'label' ? Number(filterLabelId) : undefined
			});
			filters = [...filters, created];
			filterName = '';
			filterValue = '';
			filterActionSuccess = 'Filter created and activated in Stalwart.';
		} catch (error) {
			filterFormError = messageFor(error);
		} finally {
			creatingFilter = false;
		}
	}

	async function handleToggleFilter(filter: MailFilter) {
		filterActionError = '';
		filterActionSuccess = '';
		filterBusyId = filter.id;
		try {
			const updated = await updateMailFilter(filter.id, { enabled: !filter.enabled });
			filters = filters.map((item) => (item.id === filter.id ? updated : item));
			filterActionSuccess = updated.enabled
				? `${updated.name} enabled and activated in Stalwart.`
				: `${updated.name} disabled; remaining filters are applied.`;
		} catch (error) {
			filterActionError = messageFor(error);
		} finally {
			filterBusyId = null;
		}
	}

	async function handleDeleteFilter(filter: MailFilter) {
		if (pendingDeleteFilterId !== filter.id) {
			pendingDeleteFilterId = filter.id;
			return;
		}
		filterActionError = '';
		filterActionSuccess = '';
		filterBusyId = filter.id;
		try {
			await deleteMailFilter(filter.id);
			pendingDeleteFilterId = null;
			filters = filters.filter((item) => item.id !== filter.id);
			filterActionSuccess = `${filter.name} deleted.`;
		} catch (error) {
			filterActionError = messageFor(error);
		} finally {
			filterBusyId = null;
		}
	}

	async function handleAddSenderEntry(event: SubmitEvent, list: 'allow' | 'deny') {
		event.preventDefault();
		senderListFormError = '';
		senderListSuccess = '';
		if (list === 'allow') {
			if (!newAllowEntry.trim()) {
				senderListFormError = 'Enter an email address or domain to allow.';
				return;
			}
		} else if (!newDenyEntry.trim()) {
			senderListFormError = 'Enter an email address or domain to deny.';
			return;
		}
		const entry = list === 'allow' ? newAllowEntry.trim() : newDenyEntry.trim();
		if (list === 'allow') addingAllowEntry = true;
		else addingDenyEntry = true;
		try {
			const created = await createMailSenderListEntry({ list, entry });
			senderListItems = [...senderListItems, created];
			if (list === 'allow') newAllowEntry = '';
			else newDenyEntry = '';
			senderListSuccess = `${created.entry} added to the ${list} list and applied to Stalwart.`;
		} catch (error) {
			senderListFormError = messageFor(error);
		} finally {
			if (list === 'allow') addingAllowEntry = false;
			else addingDenyEntry = false;
		}
	}

	async function handleDeleteSenderEntry(item: MailSenderListEntry) {
		senderListFormError = '';
		senderListSuccess = '';
		senderListBusyId = item.id;
		try {
			await deleteMailSenderListEntry(item.id);
			senderListItems = senderListItems.filter((entry) => entry.id !== item.id);
			senderListSuccess = `${item.entry} removed from the ${item.list} list.`;
		} catch (error) {
			senderListFormError = messageFor(error);
		} finally {
			senderListBusyId = null;
		}
	}

	async function handleSaveVacation(event: SubmitEvent) {
		event.preventDefault();
		vacationError = '';
		vacationSuccess = '';
		if (vacationEnabled && !vacationBody.trim()) {
			vacationError = 'Write an auto-reply message before enabling vacation replies.';
			return;
		}
		vacationSaving = true;
		try {
			const saved = await updateMailVacation({
				enabled: vacationEnabled,
				subject: vacationSubject,
				text_body: vacationBody
			});
			vacationEnabled = saved.enabled;
			vacationSubject = saved.subject ?? '';
			vacationBody = saved.text_body ?? '';
			vacationSuccess = saved.enabled
				? 'Vacation auto-reply saved and enabled in Stalwart.'
				: 'Vacation auto-reply settings saved (disabled).';
		} catch (error) {
			vacationError = messageFor(error);
		} finally {
			vacationSaving = false;
		}
	}

	function filterConditionSummary(filter: MailFilter): string {
		const conditions: string[] = [];
		if (filter.from_contains) conditions.push(`From contains “${filter.from_contains}”`);
		if (filter.to_contains) conditions.push(`To contains “${filter.to_contains}”`);
		if (filter.subject_contains) conditions.push(`Subject contains “${filter.subject_contains}”`);
		if (filter.body_contains) conditions.push(`Body contains “${filter.body_contains}”`);
		const condition = conditions.join(' and ') || 'No condition';
		const labelName =
			filter.target_label_id === null
				? null
				: labels.find((label) => label.id === filter.target_label_id)?.name;
		const action =
			filter.action === 'move'
				? `move to “${filter.target_mailbox ?? 'folder'}”`
				: filter.action === 'label'
					? `add label “${labelName ?? `#${filter.target_label_id ?? '?'}`}”`
					: filter.action === 'mark_read'
						? 'mark as read'
						: filter.action === 'star'
							? 'star'
							: 'delete';
		return `${condition} → ${action}`;
	}

	async function handleSavePreferences(event: SubmitEvent) {
		event.preventDefault();
		prefError = '';
		prefSuccess = '';
		prefSaving = true;
		try {
			const updated = await updateMailPreferences({
				theme: prefTheme,
				language: 'en',
				timezone: prefTimezone,
				signature: prefSignature,
				density: prefDensity,
				keyboard_shortcuts: prefShortcuts,
				group_threads: prefGroupThreads
			});
			prefTheme = updated.theme;
			prefTimezone = updated.timezone ?? '';
			prefSignature = updated.signature ?? '';
			prefDensity = updated.density;
			prefShortcuts = updated.keyboard_shortcuts;
			prefGroupThreads = updated.group_threads;
			applyTheme(updated.theme);
			prefSuccess = 'Preferences saved.';
		} catch (error) {
			prefError = messageFor(error);
		} finally {
			prefSaving = false;
		}
	}

	async function handleChangePassword(event: SubmitEvent) {
		event.preventDefault();
		passwordError = '';
		if (newPassword.length < 12) {
			passwordError = 'New password must be at least 12 characters.';
			return;
		}
		if (newPassword !== confirmPassword) {
			passwordError = 'New password and confirmation do not match.';
			return;
		}
		passwordSaving = true;
		try {
			await changeMailPassword(currentPassword, newPassword);
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
			await goto('/account/login?changed=1', { replaceState: true });
		} catch (error) {
			passwordError = messageFor(error);
		} finally {
			passwordSaving = false;
		}
	}

	async function handleTotpSetup() {
		totpError = '';
		totpSuccess = '';
		totpBusy = true;
		try {
			const data = await setupMailTotp();
			totpSetup = data;
			totpCode = '';
			try {
				totpQrSvg = await QRCode.toString(data.otpauth_uri, {
					type: 'svg',
					margin: 1,
					width: 200,
					errorCorrectionLevel: 'M',
					color: { dark: '#0f172a', light: '#ffffff' }
				});
			} catch {
				totpQrSvg = '';
			}
		} catch (error) {
			totpError = messageFor(error);
		} finally {
			totpBusy = false;
		}
	}

	async function copyText(text: string, target: 'secret' | 'app') {
		try {
			await navigator.clipboard.writeText(text);
			if (target === 'secret') secretCopied = true;
			if (target === 'app') createdSecretCopied = true;
		} catch {
			if (target === 'secret') secretCopied = false;
			if (target === 'app') createdSecretCopied = false;
		}
	}

	async function handleTotpEnable(event: SubmitEvent) {
		event.preventDefault();
		totpError = '';
		totpSuccess = '';
		totpBusy = true;
		try {
			const result = await enableMailTotp(totpCode.trim());
			recoveryCodes = result.recovery_codes;
			recoverySaved = false;
			totpSetup = null;
			totpQrSvg = '';
			totpCode = '';
			await refreshAccount();
		} catch (error) {
			totpError = messageFor(error);
			totpCode = '';
		} finally {
			totpBusy = false;
		}
	}

	function finishRecoveryCodes() {
		if (!recoverySaved) return;
		recoveryCodes = [];
		totpSuccess = 'Two-factor authentication is enabled.';
	}

	async function handleTotpDisable(event: SubmitEvent) {
		event.preventDefault();
		totpError = '';
		totpSuccess = '';
		totpBusy = true;
		try {
			const result = await disableMailTotp(disableCode.trim());
			disableCode = '';
			await refreshAccount();
			totpSuccess = result.message;
		} catch (error) {
			totpError = messageFor(error);
			disableCode = '';
		} finally {
			totpBusy = false;
		}
	}

	async function handleCreateAppPassword(event: SubmitEvent) {
		event.preventDefault();
		appError = '';
		appActionError = '';
		appActionSuccess = '';
		createdApp = null;
		createdSecretCopied = false;
		if (!appLabel.trim()) {
			appError = 'Enter a label for the app password.';
			return;
		}
		appCreating = true;
		try {
			const days = appExpiry === '0' ? null : Number.parseInt(appExpiry, 10);
			createdApp = await createMailAppPassword(appLabel, days);
			appLabel = '';
			await refreshAppPasswords();
		} catch (error) {
			appError = messageFor(error);
		} finally {
			appCreating = false;
		}
	}

	async function handleRevokeAppPassword(password: MailAppPassword) {
		if (pendingRevokeId !== password.id) {
			pendingRevokeId = password.id;
			return;
		}
		appActionError = '';
		appActionSuccess = '';
		appBusyId = password.id;
		try {
			await deleteMailAppPassword(password.id);
			pendingRevokeId = null;
			if (createdApp?.id === password.id) createdApp = null;
			appActionSuccess = `${password.description} was revoked.`;
			await refreshAppPasswords();
		} catch (error) {
			appActionError = messageFor(error);
		} finally {
			appBusyId = null;
		}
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
	const alertErrorClass =
		'rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200';
	const alertSuccessClass =
		'rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm leading-6 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200';
</script>

<svelte:head>
	<title>Account — Dmail</title>
</svelte:head>

<div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
	<header class="border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70">
		<div class="mx-auto flex max-w-5xl items-center justify-between gap-4 px-6 py-4">
			<a
				href="/account"
				class="flex items-center gap-3 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
			>
				<img src={dmailMark} alt="" class="h-9 w-9" width="36" height="36" />
				<span class="text-lg font-bold tracking-tight">Dmail</span>
				<span
					class="rounded-full bg-emerald-600/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:bg-emerald-400/10 dark:text-emerald-200"
				>
					Mailbox
				</span>
			</a>
			<div class="flex items-center gap-2 sm:gap-3">
				{#if account}
					<span class="hidden text-sm text-slate-600 sm:inline dark:text-slate-300">{account.email}</span>
				{/if}
				<a href="/mail" class="{primaryButtonClass} px-3 py-2 text-xs">Open webmail</a>
				<button
					type="button"
					class="{secondaryButtonClass} px-3 py-2 text-xs"
					onclick={() => void handleLogout()}
				>
					Sign out
				</button>
			</div>
		</div>
	</header>

	<main class="mx-auto max-w-5xl px-6 py-10">
		{#if loading}
			<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Loading your account…</p>
		{:else if loadError}
			<div role="alert" class={alertErrorClass}>{loadError}</div>
			<button type="button" class="{secondaryButtonClass} mt-4" onclick={() => void initialise()}>
				Try again
			</button>
		{:else if account}
			<div class="max-w-2xl">
				<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">
					Mailbox account
				</p>
				<h1 class="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white">
					{account.display_name || account.email}
				</h1>
				<p class="mt-3 leading-7 text-slate-600 dark:text-slate-300">
					Manage your profile, password, two-factor authentication, and app passwords for mail
					clients, or open webmail to read and send messages.
				</p>
			</div>

			<div class="mt-8 grid gap-5 lg:grid-cols-2">
				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Profile and quota</h2>
					<dl class="mt-4 space-y-2 text-sm">
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Email</dt>
							<dd class="break-all text-right font-medium">{account.email}</dd>
						</div>
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Storage used</dt>
							<dd class="font-medium">
								{formatBytes(account.used_disk_quota)} / {formatBytes(account.max_disk_quota)}
							</dd>
						</div>
					</dl>
					<div class="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
						<div class="h-full rounded-full bg-blue-600" style="width: {quotaPercent}%"></div>
					</div>
					<form class="mt-5" onsubmit={handleSaveProfile} novalidate>
						{#if profileError}
							<div role="alert" class="{alertErrorClass} mb-3">{profileError}</div>
						{/if}
						{#if profileSuccess}
							<div role="status" class="{alertSuccessClass} mb-3">{profileSuccess}</div>
						{/if}
						<label for="display-name" class={labelClass}>Display name</label>
						<input
							id="display-name"
							type="text"
							autocomplete="name"
							maxlength="100"
							bind:value={displayName}
							class={inputClass}
							disabled={profileSaving}
						/>
						<button type="submit" class="{primaryButtonClass} mt-3 px-4 py-2 text-xs" disabled={profileSaving}>
							{profileSaving ? 'Saving…' : 'Save display name'}
						</button>
					</form>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Preferences</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Theme applies to Dmail pages in this browser. The timezone is used for message dates
						in webmail, and the signature is added to new messages and replies. Choose compact
						message-list density, optional conversation grouping, and optionally disable webmail
						keyboard shortcuts.
					</p>
					<form class="mt-4" onsubmit={handleSavePreferences} novalidate>
						{#if prefError}
							<div role="alert" class="{alertErrorClass} mb-3">{prefError}</div>
						{/if}
						{#if prefSuccess}
							<div role="status" class="{alertSuccessClass} mb-3">{prefSuccess}</div>
						{/if}
						<div class="grid gap-3 sm:grid-cols-2">
							<div>
								<label for="pref-theme" class={labelClass}>Theme</label>
								<select id="pref-theme" bind:value={prefTheme} class={inputClass} disabled={prefSaving}>
									<option value="system">System</option>
									<option value="light">Light</option>
									<option value="dark">Dark</option>
								</select>
							</div>
							<div>
								<label for="pref-timezone" class={labelClass}>Time zone</label>
								<select id="pref-timezone" bind:value={prefTimezone} class={inputClass} disabled={prefSaving}>
									{#each TIMEZONE_OPTIONS as zone}
										<option value={zone}>{zone || 'Browser default'}</option>
									{/each}
								</select>
							</div>
							<div>
								<label for="pref-density" class={labelClass}>Message list density</label>
								<select id="pref-density" bind:value={prefDensity} class={inputClass} disabled={prefSaving}>
									<option value="comfortable">Comfortable</option>
									<option value="compact">Compact</option>
								</select>
							</div>
						</div>
						<label class="mt-3 flex items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
							<input
								id="pref-group-threads"
								type="checkbox"
								bind:checked={prefGroupThreads}
								class="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
								disabled={prefSaving}
							/>
							<span>Group messages by conversation in webmail lists</span>
						</label>
						<label class="mt-3 flex items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
							<input
								type="checkbox"
								bind:checked={prefShortcuts}
								class="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
								disabled={prefSaving}
							/>
							<span>Enable keyboard shortcuts in webmail</span>
						</label>
						<label for="pref-signature" class="{labelClass} mt-3">Email signature</label>
						<textarea
							id="pref-signature"
							rows="4"
							maxlength="2000"
							placeholder={'—\nAlice'}
							bind:value={prefSignature}
							class={inputClass}
							disabled={prefSaving}
						></textarea>
						<button type="submit" class="{primaryButtonClass} mt-3 px-4 py-2 text-xs" disabled={prefSaving}>
							{prefSaving ? 'Saving…' : 'Save preferences'}
						</button>
					</form>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Vacation auto-reply</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						When enabled, Stalwart sends an automatic reply to incoming messages. Automated
						senders and mailing lists are usually skipped by the server.
					</p>
					<form class="mt-4" onsubmit={handleSaveVacation} novalidate>
						{#if vacationError}
							<div role="alert" class="{alertErrorClass} mb-3">{vacationError}</div>
						{/if}
						{#if vacationSuccess}
							<div role="status" class="{alertSuccessClass} mb-3">{vacationSuccess}</div>
						{/if}
						<label class="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-200">
							<input
								type="checkbox"
								bind:checked={vacationEnabled}
								class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
								disabled={vacationSaving}
							/>
							<span>Enable vacation auto-reply</span>
						</label>
						<label for="vacation-subject" class="{labelClass} mt-3">Auto-reply subject</label>
						<input
							id="vacation-subject"
							type="text"
							autocomplete="off"
							maxlength="200"
							placeholder="Out of office"
							bind:value={vacationSubject}
							class={inputClass}
							disabled={vacationSaving}
						/>
						<label for="vacation-body" class="{labelClass} mt-3">Auto-reply message</label>
						<textarea
							id="vacation-body"
							rows="5"
							maxlength="2000"
							placeholder="I am currently away and will reply as soon as possible."
							bind:value={vacationBody}
							class={inputClass}
							disabled={vacationSaving}
						></textarea>
						<button type="submit" class="{primaryButtonClass} mt-3 px-4 py-2 text-xs" disabled={vacationSaving}>
							{vacationSaving ? 'Saving…' : 'Save vacation settings'}
						</button>
					</form>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Sender allow / deny lists</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Personal sender rules for this mailbox, compiled into the same Sieve script as your
						filters. Denied senders are marked <code class="font-mono text-xs">$junk</code> and moved to
						Junk; allowed senders keep in Inbox and are marked
						<code class="font-mono text-xs">$notjunk</code>. Deny rules run before allow rules.
						Enter an exact email address or domain (up to 100 entries per list).
					</p>
					{#if senderListError}
						<div role="alert" class="{alertErrorClass} mt-3">{senderListError}</div>
					{/if}
					{#if senderListFormError}
						<div role="alert" class="{alertErrorClass} mt-3">{senderListFormError}</div>
					{/if}
					{#if senderListSuccess}
						<div role="status" class="{alertSuccessClass} mt-3">{senderListSuccess}</div>
					{/if}
					<div class="mt-4 grid gap-4 md:grid-cols-2">
						<div class="rounded-xl border border-slate-200 p-4 dark:border-slate-700">
							<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">Allowlist</h3>
							<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
								Mail from these senders stays in Inbox and is marked not junk.
							</p>
							{#if senderListItems.filter((item) => item.list === 'allow').length === 0}
								<p class="mt-2 text-xs text-slate-500 dark:text-slate-400">No allowed senders yet.</p>
							{:else}
								<ul class="mt-2 divide-y divide-slate-100 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
									{#each senderListItems.filter((item) => item.list === 'allow') as item (item.id)}
										<li class="flex items-center justify-between gap-2 px-3 py-2 text-sm">
											<span class="break-all font-mono text-xs text-slate-800 dark:text-slate-200">{item.entry}</span>
											<button
												type="button"
												class="shrink-0 rounded-lg border border-red-300 px-2 py-1 text-xs font-semibold text-red-700 hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
												disabled={senderListBusyId !== null}
												onclick={() => void handleDeleteSenderEntry(item)}
											>
												{senderListBusyId === item.id ? 'Removing…' : 'Remove'}
											</button>
										</li>
									{/each}
								</ul>
							{/if}
							<form class="mt-3 flex flex-wrap gap-2" onsubmit={(event) => void handleAddSenderEntry(event, 'allow')} novalidate>
								<input
									type="text"
									autocomplete="off"
									aria-label="Allowlist email or domain"
									placeholder="friend@example.com or example.com"
									maxlength="253"
									bind:value={newAllowEntry}
									class="min-w-0 flex-1 {inputClass}"
									disabled={addingAllowEntry}
								/>
								<button type="submit" class="{secondaryButtonClass} px-3 py-1.5 text-xs" disabled={addingAllowEntry}>
									{addingAllowEntry ? 'Adding…' : 'Allow'}
								</button>
							</form>
						</div>
						<div class="rounded-xl border border-slate-200 p-4 dark:border-slate-700">
							<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">Denylist</h3>
							<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
								Mail from these senders is marked junk and moved to Junk.
							</p>
							{#if senderListItems.filter((item) => item.list === 'deny').length === 0}
								<p class="mt-2 text-xs text-slate-500 dark:text-slate-400">No denied senders yet.</p>
							{:else}
								<ul class="mt-2 divide-y divide-slate-100 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
									{#each senderListItems.filter((item) => item.list === 'deny') as item (item.id)}
										<li class="flex items-center justify-between gap-2 px-3 py-2 text-sm">
											<span class="break-all font-mono text-xs text-slate-800 dark:text-slate-200">{item.entry}</span>
											<button
												type="button"
												class="shrink-0 rounded-lg border border-red-300 px-2 py-1 text-xs font-semibold text-red-700 hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
												disabled={senderListBusyId !== null}
												onclick={() => void handleDeleteSenderEntry(item)}
											>
												{senderListBusyId === item.id ? 'Removing…' : 'Remove'}
											</button>
										</li>
									{/each}
								</ul>
							{/if}
							<form class="mt-3 flex flex-wrap gap-2" onsubmit={(event) => void handleAddSenderEntry(event, 'deny')} novalidate>
								<input
									type="text"
									autocomplete="off"
									aria-label="Denylist email or domain"
									placeholder="spam@example.com or spam.example"
									maxlength="253"
									bind:value={newDenyEntry}
									class="min-w-0 flex-1 {inputClass}"
									disabled={addingDenyEntry}
								/>
								<button type="submit" class="{secondaryButtonClass} px-3 py-1.5 text-xs" disabled={addingDenyEntry}>
									{addingDenyEntry ? 'Adding…' : 'Deny'}
								</button>
							</form>
						</div>
					</div>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Mail filters</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Rules run in Stalwart when mail arrives. Dmail generates and activates a Sieve script
						named <code class="font-mono text-xs">dmail-filters</code> for this mailbox. Do not edit
						that script elsewhere while using Dmail filters.
					</p>
					{#if filterActionError}
						<div role="alert" class="{alertErrorClass} mt-3">{filterActionError}</div>
					{/if}
					{#if filterActionSuccess}
						<div role="status" class="{alertSuccessClass} mt-3">{filterActionSuccess}</div>
					{/if}
					{#if filtersError}
						<div role="alert" class="{alertErrorClass} mt-3">{filtersError}</div>
					{:else}
						{#if filters.length === 0}
							<p class="mt-3 text-sm text-slate-600 dark:text-slate-300">No filters yet.</p>
						{:else}
							<ul class="mt-3 divide-y divide-slate-100 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
								{#each filters as filter (filter.id)}
									<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-sm">
										<div class="min-w-0">
											<p class="font-medium text-slate-900 dark:text-slate-100">
												{filter.name}
												{#if !filter.enabled}
													<span class="ml-1 rounded-full bg-slate-500/10 px-2 py-0.5 text-[11px] font-semibold text-slate-600 dark:text-slate-300">
														Disabled
													</span>
												{/if}
											</p>
											<p class="break-words text-xs text-slate-500 dark:text-slate-400">
												{filterConditionSummary(filter)}
											</p>
										</div>
										<div class="flex flex-wrap gap-2">
											{#if pendingDeleteFilterId === filter.id}
												<button
													type="button"
													class="inline-flex items-center justify-center rounded-lg border border-red-600 bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 disabled:opacity-60"
													disabled={filterBusyId !== null}
													onclick={() => void handleDeleteFilter(filter)}
												>
													{filterBusyId === filter.id ? 'Deleting…' : 'Confirm delete'}
												</button>
												<button
													type="button"
													class="{secondaryButtonClass} px-2.5 py-1.5 text-xs"
													disabled={filterBusyId !== null}
													onclick={() => (pendingDeleteFilterId = null)}
												>
													Cancel
												</button>
											{:else}
												<button
													type="button"
													class="{secondaryButtonClass} px-2.5 py-1.5 text-xs"
													disabled={filterBusyId !== null}
													onclick={() => void handleToggleFilter(filter)}
												>
													{filter.enabled ? 'Disable' : 'Enable'}
												</button>
												<button
													type="button"
													class="inline-flex items-center justify-center rounded-lg border border-red-300 px-2.5 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
													disabled={filterBusyId !== null}
													onclick={() => void handleDeleteFilter(filter)}
												>
													Delete
												</button>
											{/if}
										</div>
									</li>
								{/each}
							</ul>
						{/if}

						<form class="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-950/40" onsubmit={handleCreateFilter} novalidate>
							{#if filterFormError}
								<div role="alert" class="{alertErrorClass} mb-3">{filterFormError}</div>
							{/if}
							<div class="grid gap-3 sm:grid-cols-2">
								<div>
									<label for="filter-name" class={labelClass}>Filter name (optional)</label>
									<input
										id="filter-name"
										type="text"
										autocomplete="off"
										maxlength="80"
										placeholder="Boss mail"
										bind:value={filterName}
										class={inputClass}
										disabled={creatingFilter}
									/>
								</div>
								<div>
									<label for="filter-field" class={labelClass}>Match field</label>
									<select id="filter-field" bind:value={filterField} class={inputClass} disabled={creatingFilter}>
										<option value="from">From</option>
										<option value="to">To</option>
										<option value="subject">Subject</option>
										<option value="body">Body</option>
									</select>
								</div>
								<div>
									<label for="filter-value" class={labelClass}>Contains</label>
									<input
										id="filter-value"
										type="text"
										autocomplete="off"
										maxlength="200"
										placeholder="boss@example.com"
										bind:value={filterValue}
										class={inputClass}
										disabled={creatingFilter}
									/>
								</div>
								<div>
									<label for="filter-action" class={labelClass}>Action</label>
									<select id="filter-action" bind:value={filterAction} class={inputClass} disabled={creatingFilter}>
										<option value="move">Move to folder</option>
										<option value="mark_read">Mark as read</option>
										<option value="star">Star</option>
										<option value="delete">Delete</option>
										<option value="label">Add label</option>
									</select>
								</div>
								{#if filterAction === 'move'}
									<div class="sm:col-span-2">
										<label for="filter-target" class={labelClass}>Destination folder</label>
										<select id="filter-target" bind:value={filterTarget} class={inputClass} disabled={creatingFilter || folders.length === 0}>
											{#each folders as folder (folder.id)}
												<option value={folder.name}>{folder.name}</option>
											{/each}
										</select>
									</div>
								{/if}
								{#if filterAction === 'label'}
									<div class="sm:col-span-2">
										<label for="filter-label" class={labelClass}>Label to add</label>
										<select id="filter-label" bind:value={filterLabelId} class={inputClass} disabled={creatingFilter || labels.length === 0}>
											<option value="">Choose a label</option>
											{#each labels as label (label.id)}
												<option value={String(label.id)}>{label.name}</option>
											{/each}
										</select>
										{#if labels.length === 0}
											<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
												Create a label in Mail labels below before adding a label filter.
											</p>
										{/if}
									</div>
								{/if}
							</div>
							<button
								type="submit"
								class="{primaryButtonClass} mt-3 px-4 py-2 text-xs"
								disabled={creatingFilter || (filterAction === 'move' && folders.length === 0) || (filterAction === 'label' && labels.length === 0)}
							>
								{creatingFilter ? 'Adding…' : 'Add filter'}
							</button>
						</form>
					{/if}
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Mail labels</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Labels are stored as Stalwart email keywords and can be applied to messages in
						webmail. Names are case-insensitive; each mailbox can have up to 30 labels.
					</p>
					{#if labelActionError}
						<div role="alert" class="{alertErrorClass} mt-3">{labelActionError}</div>
					{/if}
					{#if labelActionSuccess}
						<div role="status" class="{alertSuccessClass} mt-3">{labelActionSuccess}</div>
					{/if}
					{#if labels.length === 0}
						<p class="mt-3 text-sm text-slate-600 dark:text-slate-300">No labels yet.</p>
					{:else}
						<ul class="mt-3 divide-y divide-slate-100 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
							{#each labels as label (label.id)}
								<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-sm">
									<span class="font-medium text-slate-900 dark:text-slate-100">{label.name}</span>
									<div class="flex flex-wrap gap-2">
										{#if pendingDeleteLabelId === label.id}
											<button
												type="button"
												class="inline-flex items-center justify-center rounded-lg border border-red-600 bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 disabled:opacity-60"
												disabled={labelBusyId !== null}
												onclick={() => void handleDeleteLabel(label)}
											>
												{labelBusyId === label.id ? 'Deleting…' : 'Confirm delete'}
											</button>
											<button
												type="button"
												class="{secondaryButtonClass} px-2.5 py-1.5 text-xs"
												disabled={labelBusyId !== null}
												onclick={() => (pendingDeleteLabelId = null)}
											>
												Cancel
											</button>
										{:else}
											<button
												type="button"
												class="inline-flex items-center justify-center rounded-lg border border-red-300 px-2.5 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
												disabled={labelBusyId !== null}
												onclick={() => void handleDeleteLabel(label)}
											>
												Delete
											</button>
										{/if}
									</div>
								</li>
							{/each}
						</ul>
					{/if}
					<form class="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-950/40" onsubmit={handleCreateLabel} novalidate>
						{#if labelError}
							<div role="alert" class="{alertErrorClass} mb-3">{labelError}</div>
						{/if}
						<label for="label-name" class={labelClass}>New label name</label>
						<input
							id="label-name"
							type="text"
							autocomplete="off"
							maxlength="40"
							placeholder="Work"
							bind:value={labelName}
							class={inputClass}
							disabled={labelCreating}
						/>
						<button type="submit" class="{primaryButtonClass} mt-3 px-4 py-2 text-xs" disabled={labelCreating}>
							{labelCreating ? 'Creating…' : 'Create label'}
						</button>
					</form>
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Change password</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Changing your password signs out every Dmail web session for this mailbox. Mail
						clients keep using their app passwords.
					</p>
					<form class="mt-4" onsubmit={handleChangePassword} novalidate>
						{#if passwordError}
							<div role="alert" class="{alertErrorClass} mb-3">{passwordError}</div>
						{/if}
						<label for="current-password" class={labelClass}>Current password</label>
						<input
							id="current-password"
							type="password"
							autocomplete="current-password"
							bind:value={currentPassword}
							class={inputClass}
							disabled={passwordSaving}
						/>
						<label for="new-password" class="{labelClass} mt-3">New password</label>
						<input
							id="new-password"
							type="password"
							autocomplete="new-password"
							placeholder="At least 12 characters"
							bind:value={newPassword}
							class={inputClass}
							disabled={passwordSaving}
						/>
						<label for="confirm-new-password" class="{labelClass} mt-3">Confirm new password</label>
						<input
							id="confirm-new-password"
							type="password"
							autocomplete="new-password"
							bind:value={confirmPassword}
							class={inputClass}
							disabled={passwordSaving}
						/>
						<button type="submit" class="{primaryButtonClass} mt-4 px-4 py-2 text-xs" disabled={passwordSaving}>
							{passwordSaving ? 'Changing…' : 'Change password'}
						</button>
					</form>
				</section>

				<section class={cardClass}>
					<div class="flex items-start justify-between gap-3">
						<div>
							<h2 class="text-base font-semibold text-slate-950 dark:text-white">Two-factor authentication</h2>
							<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
								Adds a one-time code from an authenticator app to Dmail web sign-in.
							</p>
						</div>
						<span
							class={account.totp_enabled
								? 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300'
								: 'rounded-full bg-slate-500/10 px-2.5 py-1 text-xs font-semibold text-slate-700 dark:text-slate-300'}
						>
							{account.totp_enabled ? 'Enabled' : 'Disabled'}
						</span>
					</div>

					{#if totpError}
						<div role="alert" class="{alertErrorClass} mt-4">{totpError}</div>
					{/if}
					{#if totpSuccess}
						<div role="status" class="{alertSuccessClass} mt-4">{totpSuccess}</div>
					{/if}

					{#if recoveryCodes.length > 0}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
						>
							Save these recovery codes now; they will not be shown again. Each code works once
							if you lose access to your authenticator app.
						</div>
						<ul
							class="mt-3 grid grid-cols-2 gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-sm dark:border-slate-700 dark:bg-slate-950/60"
							aria-label="Recovery codes"
						>
							{#each recoveryCodes as recoveryCode}
								<li class="rounded-lg bg-white px-2 py-1 text-center dark:bg-slate-900">{recoveryCode}</li>
							{/each}
						</ul>
						<label class="mt-3 flex items-start gap-3 text-sm text-slate-700 dark:text-slate-200">
							<input
								type="checkbox"
								bind:checked={recoverySaved}
								class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
							/>
							<span>I have stored these recovery codes in a safe place.</span>
						</label>
						<button
							type="button"
							class="{primaryButtonClass} mt-3 px-4 py-2 text-xs"
							disabled={!recoverySaved}
							onclick={finishRecoveryCodes}
						>
							I have saved my recovery codes
						</button>
					{:else if account.totp_enabled}
						<p class="mt-3 text-sm text-slate-600 dark:text-slate-300">
							Two-factor authentication is active for Dmail web sign-in. Use an app password for
							IMAP/SMTP clients.
						</p>
						<form class="mt-4" onsubmit={handleTotpDisable} novalidate>
							<label for="disable-totp-code" class={labelClass}>Verification code or recovery code</label>
							<input
								id="disable-totp-code"
								type="text"
								autocomplete="one-time-code"
								bind:value={disableCode}
								placeholder="123456 or xxxx-xxxx-xxxx-xxxx"
								class="{inputClass} font-mono"
								disabled={totpBusy}
							/>
							<button
								type="submit"
								class="mt-3 inline-flex items-center justify-center rounded-xl border border-red-300 px-4 py-2 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
								disabled={totpBusy}
							>
								{totpBusy ? 'Checking…' : 'Disable two-factor authentication'}
							</button>
						</form>
					{:else if totpSetup}
						<div class="mt-4">
							{#if totpQrSvg}
								<div class="flex justify-center">
									<div
										class="w-fit rounded-2xl border border-slate-200 bg-white p-3 shadow-sm dark:border-slate-700"
										role="img"
										aria-label="QR code for setting up Dmail mailbox two-factor authentication"
									>
										{@html totpQrSvg}
									</div>
								</div>
							{/if}
							<p class="mt-3 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
								Or enter this setup key manually
							</p>
							<div class="mt-2 flex items-center gap-2">
								<code
									class="min-w-0 flex-1 break-all rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 select-all dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
									data-testid="mail-totp-secret">{totpSetup.secret}</code
								>
								<button
									type="button"
									class="{secondaryButtonClass} px-3 py-2 text-xs"
									onclick={() => void copyText(totpSetup?.secret ?? '', 'secret')}
								>
									{secretCopied ? 'Copied' : 'Copy'}
								</button>
							</div>
							<form class="mt-4" onsubmit={handleTotpEnable} novalidate>
								<label for="enable-totp-code" class={labelClass}>Six-digit code</label>
								<input
									id="enable-totp-code"
									type="text"
									inputmode="numeric"
									autocomplete="one-time-code"
									maxlength="6"
									bind:value={totpCode}
									placeholder="000000"
									class="{inputClass} text-center font-mono text-lg tracking-[0.35em]"
									disabled={totpBusy}
								/>
								<button type="submit" class="{primaryButtonClass} mt-3 px-4 py-2 text-xs" disabled={totpBusy}>
									{totpBusy ? 'Enabling…' : 'Enable two-factor authentication'}
								</button>
							</form>
						</div>
					{:else}
						<p class="mt-3 text-sm text-slate-600 dark:text-slate-300">
							Two-factor authentication is not enabled for Dmail web sign-in.
						</p>
						<button
							type="button"
							class="{primaryButtonClass} mt-4 px-4 py-2 text-xs"
							disabled={totpBusy}
							onclick={() => void handleTotpSetup()}
						>
							{totpBusy ? 'Preparing…' : 'Set up two-factor authentication'}
						</button>
					{/if}
				</section>

				<section class={cardClass}>
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">App passwords</h2>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						Use a separate password for each mail client. App passwords are shown once and can be
						revoked individually without changing your main password.
					</p>
					<form class="mt-4 grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end" onsubmit={handleCreateAppPassword} novalidate>
						{#if appError}
							<div role="alert" class="{alertErrorClass} sm:col-span-2">{appError}</div>
						{/if}
						<div>
							<label for="app-password-label" class={labelClass}>App password label</label>
							<input
								id="app-password-label"
								type="text"
								autocomplete="off"
								maxlength="80"
								placeholder="Phone or Thunderbird"
								bind:value={appLabel}
								class={inputClass}
								disabled={appCreating}
							/>
						</div>
						<div>
							<label for="app-password-expiry" class={labelClass}>Expires</label>
							<select id="app-password-expiry" bind:value={appExpiry} class={inputClass} disabled={appCreating}>
								<option value="0">Never</option>
								<option value="30">30 days</option>
								<option value="90">90 days</option>
								<option value="365">365 days</option>
							</select>
						</div>
						<div class="sm:col-span-2">
							<button type="submit" class="{primaryButtonClass} px-4 py-2 text-xs" disabled={appCreating}>
								{appCreating ? 'Creating…' : 'Create app password'}
							</button>
						</div>
					</form>

					{#if createdApp}
						<div class="mt-4 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
							<p class="font-semibold">Copy this app password now — it will not be shown again.</p>
							<div class="mt-2 flex items-center gap-2">
								<code
									class="min-w-0 flex-1 break-all rounded-lg border border-amber-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 select-all dark:border-amber-800 dark:bg-slate-950/60 dark:text-slate-100"
									data-testid="new-app-password-secret">{createdApp.secret}</code
								>
								<button
									type="button"
									class="{secondaryButtonClass} px-3 py-2 text-xs"
									onclick={() => void copyText(createdApp?.secret ?? '', 'app')}
								>
									{createdSecretCopied ? 'Copied' : 'Copy'}
								</button>
							</div>
							<p class="mt-2 text-xs">
								Label: {createdApp.description}{#if createdApp.expires_at} · expires {formatDate(createdApp.expires_at)}{/if}
							</p>
						</div>
					{/if}

					{#if appActionError}
						<div role="alert" class="{alertErrorClass} mt-4">{appActionError}</div>
					{/if}
					{#if appActionSuccess}
						<div role="status" class="{alertSuccessClass} mt-4">{appActionSuccess}</div>
					{/if}
					{#if appPasswordsError}
						<div role="alert" class="{alertErrorClass} mt-4">{appPasswordsError}</div>
					{:else if appPasswords.length === 0}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">No app passwords yet.</p>
					{:else}
						<ul class="mt-4 divide-y divide-slate-100 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
							{#each appPasswords as password (password.id)}
								<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-sm">
									<div>
										<p class="font-medium text-slate-900 dark:text-slate-100">{password.description}</p>
										<p class="text-xs text-slate-500 dark:text-slate-400">
											Created {formatDate(password.created_at)}
											{#if password.expires_at}
												· expires {formatDate(password.expires_at)}
											{/if}
										</p>
									</div>
									<div class="flex flex-wrap gap-2">
										{#if pendingRevokeId === password.id}
											<button
												type="button"
												class="inline-flex items-center justify-center rounded-xl border border-red-600 bg-red-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60"
												disabled={appBusyId !== null}
												onclick={() => void handleRevokeAppPassword(password)}
											>
												{appBusyId === password.id ? 'Revoking…' : 'Confirm revoke'}
											</button>
											<button
												type="button"
												class="{secondaryButtonClass} px-3 py-1.5 text-xs"
												disabled={appBusyId !== null}
												onclick={() => (pendingRevokeId = null)}
											>
												Cancel
											</button>
										{:else}
											<button
												type="button"
												class="inline-flex items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
												disabled={appBusyId !== null}
												onclick={() => void handleRevokeAppPassword(password)}
											>
												Revoke
											</button>
										{/if}
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				</section>
			</div>
		{/if}
	</main>
</div>
