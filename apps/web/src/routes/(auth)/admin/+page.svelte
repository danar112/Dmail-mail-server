<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import { ApiError } from '../../../lib/api';
	import { fetchSession, logout, type AdminSummary } from '../../../lib/auth';
	import {
		createAdmin,
		createDomain,
		createMailbox,
		createMailboxAlias,
		applyUpdate,
		checkDomainDns,
		checkUpdates,
		createMailingList,
		deleteMailbox,
		deleteMailboxAlias,
		deleteMailingList,
		fetchAdmins,
		fetchAntiAbuse,
		fetchAntispam,
		fetchAuditLogs,
		fetchAuditSettings,
		fetchBackups,
		fetchDoctor,
		fetchDomains,
		fetchLogs,
		fetchMailboxes,
		fetchMailingLists,
		fetchNotifications,
		fetchOutbound,
		fetchOverview,
		fetchQueue,
		fetchSecurityPolicy,
		fetchUpdates,
		dismissUpdateBanner,
		deleteQueuedMessage,
		retryQueuedMessage,
		runBackupNow,
		rotateDomainDkim,
		setDomainCatchAll,
		testBackupConnection,
		testNotifications,
		testOutbound,
		updateAntiAbuse,
		updateAntispam,
		updateAuditSettings,
		updateBackupSettings,
		updateMailbox,
		updateMailingList,
		updateNotificationSettings,
		updateOutbound,
		updateSecurityPolicy,
		updateUpdatePolicy,
		type AdminListItem,
		type AntiAbuseSettings,
		type AntispamSettings,
		type AuditLogItem,
		type AuditSettings,
		type BackupDashboard,
		type BackupTestResult,
		type DkimRotationResponse,
		type DoctorCheck,
		type DoctorReport,
		type Domain,
		type DomainDnsCheckResponse,
		type LogEntry,
		type Mailbox,
		type MailboxAlias,
		type MailingList,
		type NotificationDashboard,
		type NotificationTestResult,
		type OutboundSettings,
		type OutboundTestResult,
		type Overview,
		type QueuedMessage,
		type SecurityPolicy,
		type UpdateDashboard,
		type UpdateOutboundInput
	} from '../../../lib/admin';

	let admin = $state<AdminSummary | null>(null);
	let overview = $state<Overview | null>(null);
	let admins = $state<AdminListItem[]>([]);
	let domains = $state<Domain[]>([]);
	let domainsError = $state('');
	let domainDnsChecks = $state<Record<string, DomainDnsCheckResponse>>({});
	let domainDnsErrors = $state<Record<string, string>>({});
	let domainDnsBusyId = $state<string | null>(null);
	let domainDkimRotations = $state<Record<string, DkimRotationResponse>>({});
	let domainDkimErrors = $state<Record<string, string>>({});
	let domainDkimConfirmId = $state<string | null>(null);
	let domainDkimBusyId = $state<string | null>(null);
	let newDomain = $state('');
	let creatingDomain = $state(false);
	let domainFormError = $state('');
	let domainFormSuccess = $state('');
	let copiedDomainId = $state<string | null>(null);
	let catchAllDrafts = $state<Record<string, string>>({});
	let catchAllBusyId = $state<string | null>(null);
	let domainActionError = $state('');
	let domainActionSuccess = $state('');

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
	let aliasName = $state('');
	let aliasDomainId = $state('');
	let aliasDescription = $state('');
	let aliasBusy = $state<'add' | string | null>(null);
	let aliasError = $state('');
	let aliasSuccess = $state('');

	let mailingLists = $state<MailingList[]>([]);
	let mailingListsError = $state('');
	let newListName = $state('');
	let newListDomainId = $state('');
	let newListDescription = $state('');
	let newListRecipients = $state('');
	let creatingList = $state(false);
	let listFormError = $state('');
	let listFormSuccess = $state('');
	let editingListId = $state<string | null>(null);
	let editListDescription = $state('');
	let editListRecipients = $state('');
	let listActionBusy = $state<'update' | 'delete' | null>(null);
	let listActionError = $state('');
	let listActionSuccess = $state('');
	let pendingDeleteListId = $state<string | null>(null);
	let doctorReport = $state<DoctorReport | null>(null);
	let doctorLoading = $state(false);
	let doctorError = $state('');
	let doctorCopied = $state(false);

	let securityPolicy = $state<SecurityPolicy | null>(null);
	let securityError = $state('');

	let updates = $state<UpdateDashboard | null>(null);
	let updatesError = $state('');
	let updatesFormError = $state('');
	let updatesFormSuccess = $state('');
	let updatesActionError = $state('');
	let updatesActionSuccess = $state('');
	let updatesSaving = $state(false);
	let updatesChecking = $state(false);
	let updatesApplying = $state(false);
	let updatesDismissing = $state(false);
	let updatesEnabled = $state(true);
	let updatesMode = $state<'notify_only' | 'auto_apply'>('notify_only');
	let updatesIntervalHours = $state('6');
	let updatesStartHour = $state('3');
	let updatesEndHour = $state('5');
	const latestUpdate = $derived(updates?.latest ?? null);
	let securitySaving = $state(false);
	let securityFormError = $state('');
	let securityFormSuccess = $state('');
	let securityForm = $state({
		adminSessionHours: '12',
		adminIdleMinutes: '30',
		adminMaxFailedAttempts: '5',
		adminLockoutMinutes: '15',
		mailboxSessionHours: '12',
		mailboxIdleMinutes: '30',
		mailboxMaxFailedAttempts: '5',
		mailboxLockoutMinutes: '15',
		minAdminPasswordLength: '12',
		minMailboxPasswordLength: '12'
	});

	let backup = $state<BackupDashboard | null>(null);
	let backupError = $state('');
	let backupFormError = $state('');
	let backupFormSuccess = $state('');
	let backupSaving = $state(false);
	let backupTesting = $state(false);
	let backupStartingRun = $state(false);
	let backupRunError = $state('');
	let backupTestResult = $state<BackupTestResult | null>(null);
	let backupEnabled = $state(true);
	let backupTarget = $state<'local' | 's3'>('local');
	let backupScheduleHours = $state('6');
	let backupRetentionCount = $state('28');
	let backupS3Endpoint = $state('');
	let backupS3Region = $state('us-east-1');
	let backupS3Bucket = $state('');
	let backupS3Prefix = $state('dmail/');
	let backupS3AccessKey = $state('');
	let backupS3SecretKey = $state('');
	let backupS3SecretSet = $state(false);
	let backupEncryptionEnabled = $state(false);
	let backupEncryptionKey = $state('');
	let backupEncryptionKeySet = $state(false);
	let backupPollTimer: ReturnType<typeof setTimeout> | null = null;

	let notifications = $state<NotificationDashboard | null>(null);
	let notificationsError = $state('');
	let notificationsFormError = $state('');
	let notificationsFormSuccess = $state('');
	let notificationsSaving = $state(false);
	let notificationsTesting = $state(false);
	let notificationsTestResult = $state<NotificationTestResult | null>(null);
	let notificationsEnabled = $state(false);
	let notificationsEmailEnabled = $state(false);
	let notificationsEmailRecipient = $state('');
	let notificationsEmailSender = $state('');
	let notificationsWebhookEnabled = $state(false);
	let notificationsWebhookUrl = $state('');
	let notificationsWebhookSecret = $state('');
	let notificationsWebhookSecretSet = $state(false);
	let notificationsDiskPercent = $state('10');
	let notificationsCertDays = $state('14');
	let notificationsQueueThreshold = $state('100');
	let notificationsCooldownMinutes = $state('60');

	let antiabuse = $state<AntiAbuseSettings | null>(null);
	let antiabuseError = $state('');
	let antiabuseFormError = $state('');
	let antiabuseFormSuccess = $state('');
	let antiabuseSaving = $state(false);
	let antiabuseUserRate = $state('200');
	let antiabuseDomainRate = $state('1000');
	let antiabuseMaxRecipients = $state('50');
	let antiabuseMessageSize = $state('50');
	let antiabuseAttachmentSize = $state('10');
	let antiabuseMaxAttachments = $state('10');

	let antispam = $state<AntispamSettings | null>(null);
	let antispamError = $state('');
	let antispamEnabled = $state(true);
	let antispamScoreSpam = $state('5');
	let antispamScoreReject = $state('0');
	let antispamScoreDiscard = $state('0');
	let antispamTrustContacts = $state(true);
	let antispamTrustReplies = $state(true);
	let antispamBlockedDomains = $state('');
	let antispamTrustedDomains = $state('');
	let antispamSaving = $state(false);
	let antispamFormError = $state('');
	let antispamFormSuccess = $state('');

	let outbound = $state<OutboundSettings | null>(null);
	let outboundError = $state('');
	let outboundMode = $state<'direct' | 'relay'>('direct');
	let outboundHost = $state('');
	let outboundPort = $state('587');
	let outboundTls = $state<'starttls' | 'implicit'>('starttls');
	let outboundUsername = $state('');
	let outboundPassword = $state('');
	let outboundPasswordSet = $state(false);
	let outboundSaving = $state(false);
	let outboundTesting = $state(false);
	let outboundFormError = $state('');
	let outboundFormSuccess = $state('');
	let outboundTestResult = $state<OutboundTestResult | null>(null);

	let queueItems = $state<QueuedMessage[]>([]);
	let queueTotal = $state(0);
	let queueSearch = $state('');
	let queueError = $state('');
	let queueActionError = $state('');
	let queueActionSuccess = $state('');
	let queueBusyId = $state<string | null>(null);
	let queueConfirmDeleteId = $state<string | null>(null);

	let logEntries = $state<LogEntry[]>([]);
	let logsError = $state('');
	let logsLoading = $state(false);
	let logsSearch = $state('');
	let logsLevel = $state('');

	const AUDIT_PAGE_SIZE = 20;
	let auditLogs = $state<AuditLogItem[]>([]);
	let auditTotal = $state(0);
	let auditOffset = $state(0);
	let auditSearch = $state('');
	let auditResult = $state('');
	let auditActor = $state('');
	let auditLoading = $state(false);
	let auditError = $state('');
	let auditSettings = $state<AuditSettings | null>(null);
	let auditRetentionDraft = $state('90');
	let auditSettingsError = $state('');
	let auditSettingsSuccess = $state('');
	let auditSettingsSaving = $state(false);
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
	const auditRangeStart = $derived(auditTotal === 0 ? 0 : auditOffset + 1);
	const auditRangeEnd = $derived(
		auditTotal === 0 ? 0 : Math.min(auditOffset + auditLogs.length, auditTotal)
	);
	const auditHasPrevious = $derived(auditOffset > 0);
	const auditHasNext = $derived(auditOffset + auditLogs.length < auditTotal);

	onMount(() => {
		void initialise();
	});

	onDestroy(() => {
		if (backupPollTimer) clearTimeout(backupPollTimer);
	});

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	function formMessageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		if (error instanceof Error && error.message) return error.message;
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
			const [nextOverview, nextAdmins] = await Promise.all([
				fetchOverview(),
				admin.role === 'superadmin' ? fetchAdmins() : Promise.resolve({ items: [] })
			]);
			overview = nextOverview;
			admins = nextAdmins.items;
			await loadAuditLogs();

			try {
				applyUpdates(await fetchUpdates());
				updatesError = '';
			} catch (error) {
				updates = null;
				updatesError = messageFor(error);
			}

			if (admin.role === 'superadmin') {
				try {
					applySecurityPolicy(await fetchSecurityPolicy());
					securityError = '';
				} catch (error) {
					securityPolicy = null;
					securityError = messageFor(error);
				}
				try {
					applyNotifications(await fetchNotifications());
					notificationsError = '';
				} catch (error) {
					notifications = null;
					notificationsError = messageFor(error);
				}
				try {
					applyAuditSettings(await fetchAuditSettings());
					auditSettingsError = '';
				} catch (error) {
					auditSettings = null;
					auditSettingsError = messageFor(error);
				}
			} else {
				securityPolicy = null;
				securityError = '';
				notifications = null;
				notificationsError = '';
				auditSettings = null;
				auditSettingsError = '';
				auditSettingsSuccess = '';
			}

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
				if (domains.length > 0 && !domains.some((domain) => domain.id === newListDomainId)) {
					newListDomainId = domains[0].id;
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

				try {
					mailingLists = (await fetchMailingLists()).items;
					mailingListsError = '';
					if (editingListId && !mailingLists.some((list) => list.id === editingListId)) {
						editingListId = null;
					}
				} catch (error) {
					mailingLists = [];
					mailingListsError = messageFor(error);
				}

				await loadQueue();
				await loadLogs();

				try {
					applyAntispam(await fetchAntispam());
					antispamError = '';
				} catch (error) {
					antispam = null;
					antispamError = messageFor(error);
				}

				if (isSuperadmin) {
					try {
						applyOutbound(await fetchOutbound());
						outboundError = '';
					} catch (error) {
						outbound = null;
						outboundError = messageFor(error);
					}
					try {
						applyBackupDashboard(await fetchBackups());
						backupError = '';
					} catch (error) {
						backup = null;
						backupError = messageFor(error);
					}
					try {
						applyAntiAbuse(await fetchAntiAbuse());
						antiabuseError = '';
					} catch (error) {
						antiabuse = null;
						antiabuseError = messageFor(error);
					}
				} else {
					outbound = null;
					outboundError = '';
					backup = null;
					backupError = '';
					antiabuse = null;
					antiabuseError = '';
				}
			} else {
				domains = [];
				domainsError = '';
				mailboxes = [];
				mailboxesError = '';
				mailingLists = [];
				mailingListsError = '';
				queueItems = [];
				queueTotal = 0;
				queueError = '';
				logEntries = [];
				logsError = '';
				antispam = null;
				antispamError = '';
				outbound = null;
				outboundError = '';
				backup = null;
				backupError = '';
				antiabuse = null;
				antiabuseError = '';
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

	async function verifyDomainDns(domain: Domain) {
		domainDnsErrors = { ...domainDnsErrors, [domain.id]: '' };
		domainDnsBusyId = domain.id;
		try {
			const result = await checkDomainDns(domain.id);
			domainDnsChecks = { ...domainDnsChecks, [domain.id]: result };
		} catch (error) {
			domainDnsErrors = { ...domainDnsErrors, [domain.id]: messageFor(error) };
		} finally {
			if (domainDnsBusyId === domain.id) domainDnsBusyId = null;
		}
	}

	function domainDnsCheckList(domainId: string): DomainDnsCheckResponse[] {
		const check = domainDnsChecks[domainId];
		return check ? [check] : [];
	}

	function domainDkimRotationList(domainId: string): DkimRotationResponse[] {
		const rotation = domainDkimRotations[domainId];
		return rotation ? [rotation] : [];
	}

	function toggleDkimConfirm(domainId: string) {
		domainDkimConfirmId = domainDkimConfirmId === domainId ? null : domainId;
		domainDkimErrors = { ...domainDkimErrors, [domainId]: '' };
	}

	async function rotateDkim(domain: Domain) {
		domainDkimErrors = { ...domainDkimErrors, [domain.id]: '' };
		domainDkimBusyId = domain.id;
		try {
			const rotation = await rotateDomainDkim(domain.id);
			domainDkimRotations = { ...domainDkimRotations, [domain.id]: rotation };
			domainDkimConfirmId = null;
			await refreshDashboard();
		} catch (error) {
			domainDkimErrors = { ...domainDkimErrors, [domain.id]: messageFor(error) };
		} finally {
			if (domainDkimBusyId === domain.id) domainDkimBusyId = null;
		}
	}

	function auditQueryOptions() {
		return {
			limit: AUDIT_PAGE_SIZE,
			offset: auditOffset,
			search: auditSearch,
			result: auditResult,
			actor_type: auditActor
		};
	}

	async function loadAuditLogs() {
		auditLoading = true;
		auditError = '';
		try {
			const next = await fetchAuditLogs(auditQueryOptions());
			auditLogs = next.items;
			auditTotal = next.total;
			if (next.items.length === 0 && next.total > 0 && auditOffset >= next.total) {
				auditOffset = Math.max(
					0,
					Math.floor((next.total - 1) / AUDIT_PAGE_SIZE) * AUDIT_PAGE_SIZE
				);
				const retry = await fetchAuditLogs(auditQueryOptions());
				auditLogs = retry.items;
				auditTotal = retry.total;
			}
		} catch (error) {
			auditError = messageFor(error);
		} finally {
			auditLoading = false;
		}
	}

	async function applyAuditFilters(event: SubmitEvent) {
		event.preventDefault();
		auditOffset = 0;
		await loadAuditLogs();
	}

	async function clearAuditFilters() {
		auditSearch = '';
		auditResult = '';
		auditActor = '';
		auditOffset = 0;
		await loadAuditLogs();
	}

	async function changeAuditResult(event: Event) {
		auditResult = (event.currentTarget as HTMLSelectElement).value;
		auditOffset = 0;
		await loadAuditLogs();
	}

	async function changeAuditActor(event: Event) {
		auditActor = (event.currentTarget as HTMLSelectElement).value;
		auditOffset = 0;
		await loadAuditLogs();
	}

	async function changeAuditPage(offset: number) {
		auditOffset = Math.max(0, offset);
		await loadAuditLogs();
	}

	function auditExportUrl(format: 'csv' | 'json'): string {
		const params = new URLSearchParams({ format });
		if (auditSearch.trim()) params.set('search', auditSearch.trim());
		if (auditResult) params.set('result', auditResult);
		if (auditActor) params.set('actor_type', auditActor);
		return `/api/v1/admin/audit-logs/export?${params.toString()}`;
	}

	function applyAuditSettings(settings: AuditSettings) {
		auditSettings = settings;
		auditRetentionDraft = String(settings.retention_days);
	}

	async function saveAuditRetention(event: SubmitEvent) {
		event.preventDefault();
		auditSettingsError = '';
		auditSettingsSuccess = '';
		const days = Number(auditRetentionDraft);
		if (!Number.isInteger(days) || days < 1 || days > 3650) {
			auditSettingsError = 'Retention must be a whole number between 1 and 3650 days.';
			return;
		}
		auditSettingsSaving = true;
		try {
			const saved = await updateAuditSettings(days);
			applyAuditSettings(saved);
			auditSettingsSuccess = `Audit retention set to ${saved.retention_days} days; expired events were removed.`;
			auditOffset = 0;
			await loadAuditLogs();
		} catch (error) {
			auditSettingsError = messageFor(error);
		} finally {
			auditSettingsSaving = false;
		}
	}

	async function saveCatchAll(event: SubmitEvent, domain: Domain) {
		event.preventDefault();
		domainActionError = '';
		domainActionSuccess = '';
		const address = (catchAllDrafts[domain.id] ?? '').trim();
		if (!address) {
			domainActionError = `Enter a catch-all address for ${domain.name} or use Clear.`;
			return;
		}
		catchAllBusyId = domain.id;
		try {
			const updated = await setDomainCatchAll(domain.id, address);
			catchAllDrafts[domain.id] = '';
			domainActionSuccess = updated.catch_all
				? `Catch-all for ${domain.name} is now ${updated.catch_all}.`
				: `Catch-all for ${domain.name} was cleared.`;
			await refreshDashboard();
		} catch (error) {
			domainActionError = messageFor(error);
		} finally {
			catchAllBusyId = null;
		}
	}

	async function clearCatchAll(domain: Domain) {
		domainActionError = '';
		domainActionSuccess = '';
		catchAllBusyId = domain.id;
		try {
			await setDomainCatchAll(domain.id, null);
			catchAllDrafts[domain.id] = '';
			domainActionSuccess = `Catch-all for ${domain.name} was cleared.`;
			await refreshDashboard();
		} catch (error) {
			domainActionError = messageFor(error);
		} finally {
			catchAllBusyId = null;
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
		aliasName = '';
		aliasDomainId = domains.some((domain) => domain.id === mailbox.domain_id)
			? mailbox.domain_id
			: (domains[0]?.id ?? '');
		aliasDescription = '';
		aliasError = '';
		aliasSuccess = '';
		aliasBusy = null;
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

	async function addAlias(event: SubmitEvent, mailbox: Mailbox) {
		event.preventDefault();
		aliasError = '';
		aliasSuccess = '';
		if (!aliasName.trim()) {
			aliasError = 'Enter an alias name.';
			return;
		}
		if (!aliasDomainId) {
			aliasError = 'Choose a domain for the alias.';
			return;
		}
		const aliasAddress = `${aliasName.trim().toLowerCase()}@${domainName(aliasDomainId)}`;
		aliasBusy = 'add';
		try {
			await createMailboxAlias(mailbox.id, {
				name: aliasName,
				domain_id: aliasDomainId,
				description: aliasDescription.trim() || undefined
			});
			aliasName = '';
			aliasDescription = '';
			aliasSuccess = `${aliasAddress} now delivers to ${mailbox.email}.`;
			await refreshDashboard();
		} catch (error) {
			aliasError = messageFor(error);
		} finally {
			aliasBusy = null;
		}
	}

	async function removeAlias(mailbox: Mailbox, alias: MailboxAlias) {
		aliasError = '';
		aliasSuccess = '';
		aliasBusy = alias.key;
		try {
			await deleteMailboxAlias(mailbox.id, alias.key);
			aliasSuccess = `${alias.name}@${domainName(alias.domain_id)} was removed from ${mailbox.email}.`;
			await refreshDashboard();
		} catch (error) {
			aliasError = messageFor(error);
		} finally {
			aliasBusy = null;
		}
	}

	function parseRecipients(raw: string): string[] {
		return raw
			.split(/[\n,;]+/)
			.map((value) => value.trim())
			.filter(Boolean);
	}

	async function handleCreateMailingList(event: SubmitEvent) {
		event.preventDefault();
		listFormError = '';
		listFormSuccess = '';
		if (!newListName.trim()) {
			listFormError = 'Enter a mailing list name.';
			return;
		}
		if (!newListDomainId) {
			listFormError = 'Choose a domain for the mailing list.';
			return;
		}
		const recipients = parseRecipients(newListRecipients);
		if (recipients.length === 0) {
			listFormError = 'Add at least one recipient email address.';
			return;
		}
		creatingList = true;
		try {
			const created = await createMailingList({
				name: newListName,
				domain_id: newListDomainId,
				description: newListDescription.trim() || undefined,
				recipients
			});
			listFormSuccess = `${created.email} was created with ${created.recipients.length} recipient${created.recipients.length === 1 ? '' : 's'}.`;
			newListName = '';
			newListDescription = '';
			newListRecipients = '';
			await refreshDashboard();
		} catch (error) {
			listFormError = messageFor(error);
		} finally {
			creatingList = false;
		}
	}

	function toggleEditMailingList(list: MailingList) {
		if (editingListId === list.id) {
			editingListId = null;
			return;
		}
		editingListId = list.id;
		editListDescription = list.description ?? '';
		editListRecipients = list.recipients.join('\n');
		pendingDeleteListId = null;
		listActionError = '';
		listActionSuccess = '';
	}

	async function saveMailingList(event: SubmitEvent, list: MailingList) {
		event.preventDefault();
		listActionError = '';
		listActionSuccess = '';
		const recipients = parseRecipients(editListRecipients);
		if (recipients.length === 0) {
			listActionError = 'Add at least one recipient email address.';
			return;
		}
		listActionBusy = 'update';
		try {
			const updated = await updateMailingList(list.id, {
				description: editListDescription.trim(),
				recipients
			});
			editingListId = null;
			listActionSuccess = `${updated.email} was updated with ${updated.recipients.length} recipient${updated.recipients.length === 1 ? '' : 's'}.`;
			await refreshDashboard();
		} catch (error) {
			listActionError = messageFor(error);
		} finally {
			listActionBusy = null;
		}
	}

	async function confirmDeleteMailingList(list: MailingList) {
		if (pendingDeleteListId !== list.id) {
			pendingDeleteListId = list.id;
			return;
		}
		listActionError = '';
		listActionSuccess = '';
		listActionBusy = 'delete';
		try {
			await deleteMailingList(list.id);
			pendingDeleteListId = null;
			if (editingListId === list.id) editingListId = null;
			listActionSuccess = `${list.email} was deleted from Stalwart.`;
			await refreshDashboard();
		} catch (error) {
			listActionError = messageFor(error);
		} finally {
			listActionBusy = null;
		}
	}

	async function runDoctor() {
		doctorLoading = true;
		doctorError = '';
		doctorCopied = false;
		try {
			doctorReport = await fetchDoctor();
		} catch (error) {
			doctorError = messageFor(error);
		} finally {
			doctorLoading = false;
		}
	}

	async function copyDoctorReport() {
		if (!doctorReport) return;
		try {
			await navigator.clipboard.writeText(JSON.stringify(doctorReport, null, 2));
			doctorCopied = true;
		} catch {
			doctorCopied = false;
		}
	}

	function applySecurityPolicy(data: SecurityPolicy) {
		securityPolicy = data;
		securityForm = {
			adminSessionHours: String(data.admin_session_hours),
			adminIdleMinutes: String(data.admin_idle_minutes),
			adminMaxFailedAttempts: String(data.admin_max_failed_attempts),
			adminLockoutMinutes: String(data.admin_lockout_minutes),
			mailboxSessionHours: String(data.mailbox_session_hours),
			mailboxIdleMinutes: String(data.mailbox_idle_minutes),
			mailboxMaxFailedAttempts: String(data.mailbox_max_failed_attempts),
			mailboxLockoutMinutes: String(data.mailbox_lockout_minutes),
			minAdminPasswordLength: String(data.min_admin_password_length),
			minMailboxPasswordLength: String(data.min_mailbox_password_length)
		};
	}

	function parseSecurityNumber(label: string, raw: string, minimum: number, maximum: number): number {
		const value = Number(raw);
		if (!Number.isInteger(value) || value < minimum || value > maximum) {
			throw new Error(`${label} must be a whole number between ${minimum} and ${maximum}.`);
		}
		return value;
	}

	async function handleSaveSecurityPolicy(event: SubmitEvent) {
		event.preventDefault();
		securityFormError = '';
		securityFormSuccess = '';
		let input: Omit<SecurityPolicy, 'updated_at'>;
		try {
			input = {
				admin_session_hours: parseSecurityNumber(
					'Admin session hours',
					securityForm.adminSessionHours,
					1,
					168
				),
				admin_idle_minutes: parseSecurityNumber(
					'Admin idle timeout minutes',
					securityForm.adminIdleMinutes,
					5,
					1440
				),
				admin_max_failed_attempts: parseSecurityNumber(
					'Admin max failed attempts',
					securityForm.adminMaxFailedAttempts,
					1,
					20
				),
				admin_lockout_minutes: parseSecurityNumber(
					'Admin lockout minutes',
					securityForm.adminLockoutMinutes,
					1,
					1440
				),
				mailbox_session_hours: parseSecurityNumber(
					'Mailbox session hours',
					securityForm.mailboxSessionHours,
					1,
					168
				),
				mailbox_idle_minutes: parseSecurityNumber(
					'Mailbox idle timeout minutes',
					securityForm.mailboxIdleMinutes,
					5,
					1440
				),
				mailbox_max_failed_attempts: parseSecurityNumber(
					'Mailbox max failed attempts',
					securityForm.mailboxMaxFailedAttempts,
					1,
					20
				),
				mailbox_lockout_minutes: parseSecurityNumber(
					'Mailbox lockout minutes',
					securityForm.mailboxLockoutMinutes,
					1,
					1440
				),
				min_admin_password_length: parseSecurityNumber(
					'Minimum admin password length',
					securityForm.minAdminPasswordLength,
					8,
					128
				),
				min_mailbox_password_length: parseSecurityNumber(
					'Minimum mailbox password length',
					securityForm.minMailboxPasswordLength,
					8,
					128
				)
			};
		} catch (error) {
			securityFormError = error instanceof Error ? error.message : 'Check the security values.';
			return;
		}
		securitySaving = true;
		try {
			const saved = await updateSecurityPolicy(input);
			applySecurityPolicy(saved);
			securityFormSuccess = 'Security policy saved. New logins, lockouts, and password changes use it immediately.';
		} catch (error) {
			securityFormError = messageFor(error);
		} finally {
			securitySaving = false;
		}
	}

	function applyUpdates(data: UpdateDashboard) {
		updates = data;
		updatesEnabled = data.policy.enabled;
		updatesMode = data.policy.mode;
		updatesIntervalHours = String(data.policy.check_interval_hours);
		updatesStartHour = String(data.policy.maintenance_start_hour);
		updatesEndHour = String(data.policy.maintenance_end_hour);
	}

	async function handleSaveUpdatePolicy(event: SubmitEvent) {
		event.preventDefault();
		updatesFormError = '';
		updatesFormSuccess = '';
		updatesActionError = '';
		updatesActionSuccess = '';
		let input: Parameters<typeof updateUpdatePolicy>[0];
		try {
			const check_interval_hours = parseBackupInteger(
				'Check interval hours',
				updatesIntervalHours,
				1,
				168
			);
			const maintenance_start_hour = parseBackupInteger(
				'Maintenance start hour (UTC)',
				updatesStartHour,
				0,
				23
			);
			const maintenance_end_hour = parseBackupInteger(
				'Maintenance end hour (UTC)',
				updatesEndHour,
				0,
				23
			);
			if (maintenance_start_hour === maintenance_end_hour) {
				throw new Error('Maintenance window start and end hours must differ.');
			}
			input = {
				enabled: updatesEnabled,
				mode: updatesMode,
				check_interval_hours,
				maintenance_start_hour,
				maintenance_end_hour
			};
		} catch (error) {
			updatesFormError = formMessageFor(error);
			return;
		}
		updatesSaving = true;
		try {
			applyUpdates(await updateUpdatePolicy(input));
			updatesFormSuccess = 'Update policy saved.';
		} catch (error) {
			updatesFormError = formMessageFor(error);
		} finally {
			updatesSaving = false;
		}
	}

	async function handleCheckUpdates() {
		updatesActionError = '';
		updatesActionSuccess = '';
		updatesChecking = true;
		try {
			const dashboard = await checkUpdates();
			applyUpdates(dashboard);
			updatesActionSuccess = dashboard.latest
				? `Update check completed: Dmail ${dashboard.latest.version} is available.`
				: 'Update check completed: no newer stable release is available.';
		} catch (error) {
			updatesActionError = formMessageFor(error);
		} finally {
			updatesChecking = false;
		}
	}

	async function handleApplyUpdate() {
		updatesActionError = '';
		updatesActionSuccess = '';
		updatesApplying = true;
		try {
			applyUpdates(await applyUpdate());
			updatesActionSuccess = 'Update request sent to dmail-updater.';
		} catch (error) {
			updatesActionError = formMessageFor(error);
			try {
				applyUpdates(await fetchUpdates());
			} catch {
				// Keep the apply error visible even if refreshing the dashboard fails.
			}
		} finally {
			updatesApplying = false;
		}
	}

	async function handleDismissUpdateBanner() {
		updatesActionError = '';
		updatesActionSuccess = '';
		updatesDismissing = true;
		try {
			applyUpdates(await dismissUpdateBanner());
		} catch (error) {
			updatesActionError = formMessageFor(error);
		} finally {
			updatesDismissing = false;
		}
	}

	function applyBackupDashboard(data: BackupDashboard) {
		backup = data;
		backupEnabled = data.settings.enabled;
		backupTarget = data.settings.target;
		backupScheduleHours = String(data.settings.schedule_hours);
		backupRetentionCount = String(data.settings.retention_count);
		backupS3Endpoint = data.settings.s3_endpoint ?? '';
		backupS3Region = data.settings.s3_region;
		backupS3Bucket = data.settings.s3_bucket ?? '';
		backupS3Prefix = data.settings.s3_prefix;
		backupS3AccessKey = data.settings.s3_access_key ?? '';
		backupS3SecretKey = '';
		backupS3SecretSet = data.settings.s3_secret_key_set;
		backupEncryptionEnabled = data.settings.encryption_enabled;
		backupEncryptionKey = '';
		backupEncryptionKeySet = data.settings.encryption_key_set;
		if (data.running) {
			scheduleBackupPoll();
		} else if (backupPollTimer) {
			clearTimeout(backupPollTimer);
			backupPollTimer = null;
		}
	}

	function scheduleBackupPoll() {
		if (backupPollTimer) return;
		backupPollTimer = setTimeout(async () => {
			backupPollTimer = null;
			try {
				applyBackupDashboard(await fetchBackups());
				backupError = '';
			} catch (error) {
				backupError = messageFor(error);
				if (backup?.running) scheduleBackupPoll();
			}
		}, 1500);
	}

	function parseBackupInteger(label: string, raw: string, minimum: number, maximum: number): number {
		const value = Number(raw);
		if (!Number.isInteger(value) || value < minimum || value > maximum) {
			throw new Error(`${label} must be a whole number between ${minimum} and ${maximum}.`);
		}
		return value;
	}

	function validateBackupS3Fields(): void {
		const endpoint = backupS3Endpoint.trim();
		if (!endpoint) throw new Error('Enter an S3 endpoint URL.');
		if (!/^https?:\/\//i.test(endpoint)) {
			throw new Error('S3 endpoint URL must start with http:// or https://.');
		}
		if (!backupS3Bucket.trim()) throw new Error('Enter an S3 bucket name.');
		if (!backupS3AccessKey.trim()) throw new Error('Enter an S3 access key ID.');
		if (!backupS3SecretSet && !backupS3SecretKey) {
			throw new Error('Enter an S3 secret access key.');
		}
	}

	function generateBackupEncryptionKey(): void {
		const bytes = new Uint8Array(32);
		crypto.getRandomValues(bytes);
		backupEncryptionKey = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
	}

	async function handleSaveBackup(event: SubmitEvent) {
		event.preventDefault();
		backupFormError = '';
		backupFormSuccess = '';
		backupRunError = '';
		backupTestResult = null;
		try {
			const schedule_hours = parseBackupInteger(
				'Backup schedule hours',
				backupScheduleHours,
				1,
				168
			);
			const retention_count = parseBackupInteger(
				'Backup retention count',
				backupRetentionCount,
				1,
				365
			);
			if (backupTarget === 's3') validateBackupS3Fields();
			const encryptionKey = backupEncryptionKey.trim();
			if (encryptionKey && !/^[0-9a-fA-F]{64}$/.test(encryptionKey)) {
				throw new Error('Backup encryption key must be exactly 64 hexadecimal characters.');
			}
			if (backupEncryptionEnabled && !backupEncryptionKeySet && !encryptionKey) {
				throw new Error(
					'Enter a 64-character hex backup encryption key or generate a new one before enabling encryption.'
				);
			}
			const input: Parameters<typeof updateBackupSettings>[0] = {
				enabled: backupEnabled,
				target: backupTarget,
				schedule_hours,
				retention_count,
				s3_endpoint: backupS3Endpoint.trim(),
				s3_region: backupS3Region.trim() || 'us-east-1',
				s3_bucket: backupS3Bucket.trim(),
				s3_prefix: backupS3Prefix.trim(),
				s3_access_key: backupS3AccessKey.trim(),
				encryption_enabled: backupEncryptionEnabled
			};
			if (backupS3SecretKey) input.s3_secret_key = backupS3SecretKey;
			if (encryptionKey) input.encryption_key = encryptionKey;
			backupSaving = true;
			const saved = await updateBackupSettings(input);
			applyBackupDashboard(saved);
			backupFormSuccess =
				'Backup settings saved. The next scheduled or manual backup uses the new target, schedule, and retention.';
		} catch (error) {
			backupFormError = formMessageFor(error);
		} finally {
			backupSaving = false;
		}
	}

	async function handleTestBackup() {
		backupFormError = '';
		backupFormSuccess = '';
		backupRunError = '';
		backupTestResult = null;
		try {
			validateBackupS3Fields();
		} catch (error) {
			backupFormError = error instanceof Error ? error.message : 'Check the S3 settings.';
			return;
		}
		backupTesting = true;
		try {
			const input: Parameters<typeof testBackupConnection>[0] = {
				s3_endpoint: backupS3Endpoint.trim(),
				s3_region: backupS3Region.trim() || 'us-east-1',
				s3_bucket: backupS3Bucket.trim(),
				s3_access_key: backupS3AccessKey.trim()
			};
			if (backupS3SecretKey) input.s3_secret_key = backupS3SecretKey;
			backupTestResult = await testBackupConnection(input);
		} catch (error) {
			backupFormError = formMessageFor(error);
		} finally {
			backupTesting = false;
		}
	}

	async function handleRunBackupNow() {
		backupFormError = '';
		backupFormSuccess = '';
		backupRunError = '';
		backupTestResult = null;
		backupStartingRun = true;
		try {
			await runBackupNow();
			const next = await fetchBackups();
			applyBackupDashboard(next);
			backupRunError = '';
		} catch (error) {
			backupRunError = formMessageFor(error);
		} finally {
			backupStartingRun = false;
		}
	}

	function formatBackupDuration(durationMs: number | null): string {
		if (durationMs === null) return '—';
		if (durationMs < 1000) return `${durationMs} ms`;
		const seconds = durationMs / 1000;
		if (seconds < 60) return `${seconds.toFixed(1)} s`;
		const minutes = Math.floor(seconds / 60);
		return `${minutes}m ${Math.round(seconds % 60)}s`;
	}

	function applyAntiAbuse(data: AntiAbuseSettings) {
		antiabuse = data;
		antiabuseUserRate = String(data.max_sends_per_hour_per_user);
		antiabuseDomainRate = String(data.max_sends_per_hour_per_domain);
		antiabuseMaxRecipients = String(data.max_recipients);
		antiabuseMessageSize = String(data.max_message_size_mb);
		antiabuseAttachmentSize = String(data.max_attachment_size_mb);
		antiabuseMaxAttachments = String(data.max_attachments);
	}

	async function handleSaveAntiAbuse(event: SubmitEvent) {
		event.preventDefault();
		antiabuseFormError = '';
		antiabuseFormSuccess = '';
		try {
			const input: Parameters<typeof updateAntiAbuse>[0] = {
				max_sends_per_hour_per_user: parseBackupInteger(
					'Sends per hour per user',
					antiabuseUserRate,
					1,
					100000
				),
				max_sends_per_hour_per_domain: parseBackupInteger(
					'Sends per hour per domain',
					antiabuseDomainRate,
					1,
					100000
				),
				max_recipients: parseBackupInteger(
					'Maximum recipients per message',
					antiabuseMaxRecipients,
					1,
					1000
				),
				max_message_size_mb: parseBackupInteger(
					'Maximum message size (MB)',
					antiabuseMessageSize,
					1,
					100
				),
				max_attachment_size_mb: parseBackupInteger(
					'Maximum attachment size (MB)',
					antiabuseAttachmentSize,
					1,
					20
				),
				max_attachments: parseBackupInteger(
					'Maximum attachments per message',
					antiabuseMaxAttachments,
					1,
					50
				)
			};
			if (input.max_attachment_size_mb > input.max_message_size_mb) {
				throw new Error('Maximum attachment size cannot exceed the maximum message size.');
			}
			antiabuseSaving = true;
			const saved = await updateAntiAbuse(input);
			applyAntiAbuse(saved);
			antiabuseFormSuccess =
				'Anti-abuse limits saved and applied in Stalwart. SMTP submission and webmail use them immediately.';
		} catch (error) {
			antiabuseFormError = formMessageFor(error);
		} finally {
			antiabuseSaving = false;
		}
	}

	function applyNotifications(data: NotificationDashboard) {
		notifications = data;
		notificationsEnabled = data.settings.enabled;
		notificationsEmailEnabled = data.settings.email_enabled;
		notificationsEmailRecipient = data.settings.email_recipient ?? '';
		notificationsEmailSender = data.settings.email_sender ?? '';
		notificationsWebhookEnabled = data.settings.webhook_enabled;
		notificationsWebhookUrl = data.settings.webhook_url ?? '';
		notificationsWebhookSecret = '';
		notificationsWebhookSecretSet = data.settings.webhook_secret_set;
		notificationsDiskPercent = String(data.settings.disk_low_percent);
		notificationsCertDays = String(data.settings.certificate_expiry_days);
		notificationsQueueThreshold = String(data.settings.queue_high_threshold);
		notificationsCooldownMinutes = String(data.settings.cooldown_minutes);
	}

	function notificationEventLabel(eventType: string): string {
		const labels: Record<string, string> = {
			'backup.failed': 'Backup failed',
			'disk.low': 'Low disk space',
			'certificate.expiring': 'TLS certificate expiry',
			'queue.high': 'Mail queue buildup',
			'service.down': 'Stalwart unreachable',
			'update.available': 'Dmail update available',
			'update.success': 'Dmail update installed',
			'update.failed': 'Dmail update failed',
			test: 'Test notification'
		};
		return labels[eventType] ?? eventType;
	}

	async function handleSaveNotifications(event: SubmitEvent) {
		event.preventDefault();
		notificationsFormError = '';
		notificationsFormSuccess = '';
		notificationsTestResult = null;
		try {
			const disk_low_percent = parseBackupInteger(
				'Low disk free-space threshold',
				notificationsDiskPercent,
				1,
				99
			);
			const certificate_expiry_days = parseBackupInteger(
				'Certificate expiry threshold',
				notificationsCertDays,
				1,
				90
			);
			const queue_high_threshold = parseBackupInteger(
				'Mail queue threshold',
				notificationsQueueThreshold,
				1,
				100000
			);
			const cooldown_minutes = parseBackupInteger(
				'Notification cooldown',
				notificationsCooldownMinutes,
				1,
				1440
			);
			if (notificationsEnabled && !notificationsEmailEnabled && !notificationsWebhookEnabled) {
				throw new Error('Enable at least one notification channel before enabling notifications.');
			}
			const recipient = notificationsEmailRecipient.trim();
			const sender = notificationsEmailSender.trim();
			if (notificationsEmailEnabled) {
				if (!recipient || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient)) {
					throw new Error('Enter a valid administrator email address for email notifications.');
				}
				if (sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender)) {
					throw new Error('Enter a valid sender email address, or leave it blank to derive one.');
				}
			}
			const webhookUrl = notificationsWebhookUrl.trim();
			if (notificationsWebhookEnabled) {
				let parsed: URL;
				try {
					parsed = new URL(webhookUrl);
				} catch {
					throw new Error('Enter a valid webhook URL.');
				}
				if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
					throw new Error('Webhook URL must use http or https.');
				}
				if (parsed.username || parsed.password) {
					throw new Error('Webhook URL must not contain credentials.');
				}
			}
			const input: Parameters<typeof updateNotificationSettings>[0] = {
				enabled: notificationsEnabled,
				email_enabled: notificationsEmailEnabled,
				email_recipient: recipient,
				email_sender: sender,
				webhook_enabled: notificationsWebhookEnabled,
				webhook_url: webhookUrl,
				disk_low_percent,
				certificate_expiry_days,
				queue_high_threshold,
				cooldown_minutes
			};
			if (notificationsWebhookSecret) input.webhook_secret = notificationsWebhookSecret;
			notificationsSaving = true;
			const saved = await updateNotificationSettings(input);
			applyNotifications(saved);
			notificationsFormSuccess =
				'Notification settings saved. The monitor checks Stalwart, queue depth, disk space, and TLS expiry in the background.';
		} catch (error) {
			notificationsFormError = formMessageFor(error);
		} finally {
			notificationsSaving = false;
		}
	}

	async function handleTestNotifications() {
		notificationsFormError = '';
		notificationsFormSuccess = '';
		notificationsTestResult = null;
		notificationsTesting = true;
		try {
			notificationsTestResult = await testNotifications();
			try {
				notifications = await fetchNotifications();
			} catch {
				// Keep the test result visible even if refreshing history fails.
			}
		} catch (error) {
			notificationsFormError = formMessageFor(error);
		} finally {
			notificationsTesting = false;
		}
	}

	function applyAntispam(data: AntispamSettings) {
		antispam = data;
		antispamEnabled = data.enabled;
		antispamScoreSpam = String(data.score_spam);
		antispamScoreReject = String(data.score_reject);
		antispamScoreDiscard = String(data.score_discard);
		antispamTrustContacts = data.trust_contacts;
		antispamTrustReplies = data.trust_replies;
		antispamBlockedDomains = data.blocked_domains.join('\n');
		antispamTrustedDomains = data.trusted_domains.join('\n');
	}

	function parseDomainList(raw: string): string[] {
		return raw
			.split(/[\n,;]+/)
			.map((entry) => entry.trim())
			.filter((entry) => entry.length > 0);
	}

	async function handleSaveAntispam(event: SubmitEvent) {
		event.preventDefault();
		antispamFormError = '';
		antispamFormSuccess = '';
		const spam = Number(antispamScoreSpam);
		const reject = Number(antispamScoreReject);
		const discard = Number(antispamScoreDiscard);
		if (!Number.isFinite(spam) || spam <= 0 || spam > 100) {
			antispamFormError = 'Spam threshold must be between 0 and 100 (greater than 0).';
			return;
		}
		if (!Number.isFinite(reject) || reject < 0 || reject > 100) {
			antispamFormError = 'Reject threshold must be between 0 and 100 (0 disables).';
			return;
		}
		if (!Number.isFinite(discard) || discard < 0 || discard > 100) {
			antispamFormError = 'Discard threshold must be between 0 and 100 (0 disables).';
			return;
		}
		if (reject > 0 && reject < spam) {
			antispamFormError = 'Reject threshold must be 0 or at least the spam threshold.';
			return;
		}
		if (discard > 0 && discard < spam) {
			antispamFormError = 'Discard threshold must be 0 or at least the spam threshold.';
			return;
		}
		antispamSaving = true;
		try {
			const saved = await updateAntispam({
				enabled: antispamEnabled,
				score_spam: spam,
				score_reject: reject,
				score_discard: discard,
				trust_contacts: antispamTrustContacts,
				trust_replies: antispamTrustReplies,
				blocked_domains: parseDomainList(antispamBlockedDomains),
				trusted_domains: parseDomainList(antispamTrustedDomains)
			});
			applyAntispam(saved);
			antispamFormSuccess = 'Antispam settings saved and applied in Stalwart.';
		} catch (error) {
			antispamFormError = messageFor(error);
		} finally {
			antispamSaving = false;
		}
	}

	function applyOutbound(data: OutboundSettings) {
		outbound = data;
		outboundMode = data.mode;
		outboundHost = data.relay_host ?? '';
		outboundPort = String(data.relay_port);
		outboundTls = data.relay_tls;
		outboundUsername = data.relay_username ?? '';
		outboundPassword = '';
		outboundPasswordSet = data.relay_password_set;
		outboundTestResult = null;
	}

	async function loadQueue() {
		try {
			const page = await fetchQueue({
				search: queueSearch.trim() || undefined,
				limit: 50,
				offset: 0
			});
			queueItems = page.items;
			queueTotal = page.total;
			queueError = '';
		} catch (error) {
			queueItems = [];
			queueTotal = 0;
			queueError = messageFor(error);
		}
	}

	async function handleSearchQueue(event: SubmitEvent) {
		event.preventDefault();
		queueActionError = '';
		queueActionSuccess = '';
		await loadQueue();
	}

	async function loadLogs() {
		logsLoading = true;
		try {
			const result = await fetchLogs({
				search: logsSearch.trim() || undefined,
				level: logsLevel || undefined,
				limit: 50
			});
			logEntries = result.items;
			logsError = '';
		} catch (error) {
			logEntries = [];
			logsError = messageFor(error);
		} finally {
			logsLoading = false;
		}
	}

	async function handleSearchLogs(event: SubmitEvent) {
		event.preventDefault();
		await loadLogs();
	}

	function logLevelClass(level: string): string {
		switch (level) {
			case 'error':
				return 'rounded-full bg-red-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-red-700 dark:text-red-300';
			case 'warn':
				return 'rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-amber-700 dark:text-amber-300';
			case 'info':
				return 'rounded-full bg-blue-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-blue-700 dark:text-blue-300';
			default:
				return 'rounded-full bg-slate-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-slate-600 dark:text-slate-300';
		}
	}

	function outboundRelayError(): string {
		const host = outboundHost.trim();
		if (!host) return 'Enter a relay hostname or IP address.';
		const port = Number.parseInt(outboundPort, 10);
		if (!Number.isFinite(port) || port < 1 || port > 65535) {
			return 'Relay port must be a whole number between 1 and 65535.';
		}
		const username = outboundUsername.trim();
		if (!username && outboundPassword) {
			return 'Enter a relay username when providing a relay password.';
		}
		if (username && !outboundPassword) {
			const sameEndpoint =
				outbound?.relay_host === host &&
				outbound?.relay_port === port &&
				outbound?.relay_tls === outboundTls &&
				(outbound?.relay_username ?? '') === username;
			if (!outboundPasswordSet || !sameEndpoint) {
				return 'Enter the relay password. It is required when changing the relay endpoint or username.';
			}
		}
		return '';
	}

	function outboundRelayFields(): Omit<UpdateOutboundInput, 'mode'> {
		const fields: Omit<UpdateOutboundInput, 'mode'> = {
			relay_host: outboundHost.trim(),
			relay_port: Number.parseInt(outboundPort, 10),
			relay_tls: outboundTls,
			relay_username: outboundUsername.trim()
		};
		if (outboundPassword) fields.relay_password = outboundPassword;
		return fields;
	}

	async function handleSaveOutbound(event: SubmitEvent) {
		event.preventDefault();
		outboundFormError = '';
		outboundFormSuccess = '';
		outboundTestResult = null;
		let payload: UpdateOutboundInput;
		if (outboundMode === 'relay') {
			const validation = outboundRelayError();
			if (validation) {
				outboundFormError = validation;
				return;
			}
			payload = { mode: 'relay', ...outboundRelayFields() };
		} else {
			payload = { mode: 'direct' };
		}
		outboundSaving = true;
		try {
			const saved = await updateOutbound(payload);
			applyOutbound(saved);
			outboundFormSuccess =
				saved.mode === 'relay'
					? `Outbound mail will be delivered through ${saved.relay_host}:${saved.relay_port}.`
					: 'Outbound mail will be delivered directly to recipient MX servers.';
			await refreshDashboard();
		} catch (error) {
			outboundFormError = messageFor(error);
		} finally {
			outboundSaving = false;
		}
	}

	async function handleTestOutbound() {
		outboundFormError = '';
		outboundFormSuccess = '';
		outboundTestResult = null;
		const validation = outboundRelayError();
		if (validation) {
			outboundFormError = validation;
			return;
		}
		outboundTesting = true;
		try {
			outboundTestResult = await testOutbound(outboundRelayFields());
		} catch (error) {
			outboundFormError = messageFor(error);
		} finally {
			outboundTesting = false;
		}
	}

	async function handleRetryQueueMessage(message: QueuedMessage) {
		queueActionError = '';
		queueActionSuccess = '';
		queueBusyId = message.id;
		try {
			await retryQueuedMessage(message.id);
			queueConfirmDeleteId = null;
			queueActionSuccess = `Queued message from ${message.return_path || 'unknown sender'} was rescheduled for immediate delivery.`;
			await refreshDashboard();
		} catch (error) {
			queueActionError = messageFor(error);
		} finally {
			queueBusyId = null;
		}
	}

	async function handleDeleteQueueMessage(message: QueuedMessage) {
		if (queueConfirmDeleteId !== message.id) {
			queueConfirmDeleteId = message.id;
			return;
		}
		queueActionError = '';
		queueActionSuccess = '';
		queueBusyId = message.id;
		try {
			await deleteQueuedMessage(message.id);
			queueConfirmDeleteId = null;
			queueActionSuccess = 'Queued message deleted and delivery cancelled.';
			await refreshDashboard();
		} catch (error) {
			queueActionError = messageFor(error);
		} finally {
			queueBusyId = null;
		}
	}

	function queueStatusLabel(status: string): string {
		switch (status) {
			case 'scheduled':
				return 'Scheduled';
			case 'temporary_failure':
				return 'Retrying';
			case 'permanent_failure':
				return 'Failed';
			case 'completed':
				return 'Delivered';
			default:
				return status;
		}
	}

	function queueStatusClass(status: string): string {
		switch (status) {
			case 'scheduled':
				return 'rounded-full bg-blue-500/10 px-2.5 py-1 text-xs font-semibold text-blue-700 dark:text-blue-300';
			case 'temporary_failure':
				return 'rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-semibold text-amber-700 dark:text-amber-300';
			case 'permanent_failure':
				return 'rounded-full bg-red-500/10 px-2.5 py-1 text-xs font-semibold text-red-700 dark:text-red-300';
			case 'completed':
				return 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300';
			default:
				return 'rounded-full bg-slate-500/10 px-2.5 py-1 text-xs font-semibold text-slate-700 dark:text-slate-300';
		}
	}

	function doctorStatusClass(status: DoctorCheck['status']): string {
		switch (status) {
			case 'ok':
				return 'rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-emerald-700 dark:text-emerald-300';
			case 'warning':
				return 'rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-amber-700 dark:text-amber-300';
			case 'error':
				return 'rounded-full bg-red-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-red-700 dark:text-red-300';
			default:
				return 'rounded-full bg-slate-500/10 px-2.5 py-1 text-xs font-semibold uppercase text-slate-600 dark:text-slate-300';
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
		'domain.catch_all_updated': 'Catch-all updated',
		'domain.dns_checked': 'Domain DNS verified',
		'domain.dkim_rotated': 'DKIM keys rotated',
		'audit.exported': 'Audit log exported',
		'audit.retention_updated': 'Audit retention updated',
		'mailbox.created': 'Mailbox created',
		'mailbox.updated': 'Mailbox updated',
		'mailbox.deleted': 'Mailbox deleted',
		'mailbox.alias_created': 'Mailbox alias added',
		'mailbox.alias_deleted': 'Mailbox alias removed',
		'mailing_list.created': 'Mailing list created',
		'mailing_list.updated': 'Mailing list updated',
		'mailing_list.deleted': 'Mailing list deleted',
		'outbound.updated': 'Outbound delivery updated',
		'antispam.updated': 'Antispam settings updated',
		'security.updated': 'Security policy updated',
		'backup.settings_updated': 'Backup settings updated',
		'backup.tested': 'Backup target tested',
		'backup.completed': 'Backup completed',
		'backup.failed': 'Backup failed',
		'notification.settings_updated': 'Notification settings updated',
		'notification.tested': 'Notification channel tested',
		'antiabuse.updated': 'Anti-abuse limits updated',
		'update.policy_updated': 'Update policy updated',
		'update.checked': 'Update check completed',
		'update.apply_requested': 'Update requested',
		'update.apply_blocked': 'Update blocked',
		'update.banner_dismissed': 'Update banner dismissed',
		'admin.password_reset': 'Admin password reset (break-glass)',
		'admin.totp_reset': 'Admin 2FA reset (break-glass)',
		'admin.unlocked': 'Admin account unlocked (break-glass)',
		'queue.message_retried': 'Queued message retried',
		'queue.message_deleted': 'Queued message deleted',
		'mail.login_succeeded': 'Mailbox sign-in',
		'mail.login_failed': 'Mailbox sign-in failed',
		'mail.logout': 'Mailbox signed out',
		'mail.account_updated': 'Mailbox profile updated',
		'mail.password_changed': 'Mailbox password changed',
		'mail.totp_enabled': 'Mailbox two-factor enabled',
		'mail.totp_disabled': 'Mailbox two-factor disabled',
		'mail.totp_failed': 'Mailbox TOTP verification failed',
		'mail.recovery_code_failed': 'Mailbox recovery code failed',
		'mail.app_password_created': 'Mailbox app password created',
		'mail.app_password_revoked': 'Mailbox app password revoked'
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
		if (entry.actor_type === 'mailbox') return 'Mailbox user';
		if (entry.actor_type === 'break_glass') return 'Break-glass CLI';
		if (entry.actor_type === 'anonymous') return 'Unauthenticated';
		return entry.actor_type;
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

	function updateRunStatusLabel(status: string): string {
		switch (status) {
			case 'requested':
				return 'requested';
			case 'running':
				return 'running';
			case 'success':
				return 'success';
			case 'failed':
				return 'failed';
			case 'rolled_back':
				return 'rolled back';
			case 'rejected':
				return 'rejected';
			default:
				return status;
		}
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
						Signed in as a {admin.role} with verified two-factor authentication. Manage domains,
						mailboxes, aliases, mailing lists, and server health from this console.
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

			{#if updates?.banner.visible && updates.banner.version}
				<div
					role="status"
					class="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-900 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-100"
				>
					<div>
						<p class="font-semibold">Dmail {updates.banner.version} is available.</p>
						<p class="mt-0.5 text-xs">
							Running {updates.current_version}. Review the release notes and install when ready.
						</p>
					</div>
					<div class="flex flex-wrap items-center gap-2">
						<a
							href="#updates"
							class="rounded-lg px-3 py-1.5 text-xs font-semibold text-blue-800 underline underline-offset-2 hover:text-blue-950 dark:text-blue-200 dark:hover:text-white"
						>
							View updates
						</a>
						{#if isSuperadmin}
							<button
								type="button"
								class="{secondaryButtonClass} px-3 py-1.5 text-xs"
								disabled={updatesDismissing}
								onclick={() => void handleDismissUpdateBanner()}
							>
								{updatesDismissing ? 'Dismissing…' : 'Dismiss'}
							</button>
						{/if}
					</div>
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
					{#if domainActionError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{domainActionError}
						</div>
					{/if}
					{#if domainActionSuccess}
						<div
							role="status"
							class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
						>
							{domainActionSuccess}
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
										<th scope="col" class="px-3 py-2 font-semibold">Catch-all</th>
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
												<div class="mt-2 flex flex-wrap items-center gap-2">
													<button
														type="button"
														class="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
														disabled={domainDnsBusyId === domain.id}
														onclick={() => void verifyDomainDns(domain)}
													>
														{domainDnsBusyId === domain.id ? 'Checking DNS…' : 'Verify public DNS'}
													</button>
													<button
														type="button"
														class="rounded-lg border border-amber-300 px-2.5 py-1 text-xs font-semibold text-amber-800 transition hover:bg-amber-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-amber-700 dark:text-amber-200 dark:hover:bg-amber-950/40"
														disabled={domainDkimBusyId === domain.id}
														onclick={() => toggleDkimConfirm(domain.id)}
													>
														{domainDkimBusyId === domain.id ? 'Rotating DKIM…' : 'Rotate DKIM'}
													</button>
												</div>
												{#if domainDnsErrors[domain.id]}
													<p
														role="alert"
														class="mt-2 max-w-xl rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
													>
														{domainDnsErrors[domain.id]}
													</p>
												{/if}
												{#each domainDnsCheckList(domain.id) as dnsCheck (dnsCheck.domain_id)}
													<div
														class="mt-2 max-w-xl rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-700 dark:bg-slate-900/60"
													>
														<div class="flex flex-wrap items-center gap-2">
															<span
																class={dnsCheck.summary.status === 'ok'
																	? 'rounded-full bg-emerald-500/10 px-2 py-0.5 font-semibold text-emerald-700 dark:text-emerald-300'
																	: dnsCheck.summary.status === 'error'
																		? 'rounded-full bg-red-500/10 px-2 py-0.5 font-semibold text-red-700 dark:text-red-300'
																		: 'rounded-full bg-amber-500/10 px-2 py-0.5 font-semibold text-amber-700 dark:text-amber-300'}
															>
																{dnsCheck.summary.status}
															</span>
															<span class="text-slate-600 dark:text-slate-300">
																{dnsCheck.summary.ok} ok · {dnsCheck.summary.warning} warning · {dnsCheck.summary.error} error
															</span>
															<span class="text-slate-500 dark:text-slate-400">
																{formatDate(dnsCheck.generated_at)}
															</span>
														</div>
														<ul class="mt-2 space-y-2">
															{#each dnsCheck.checks as check (check.id)}
																<li>
																	<div class="flex flex-wrap items-center gap-2">
																		<span class="font-semibold text-slate-800 dark:text-slate-100">
																			{check.title}
																		</span>
																		<span class={doctorStatusClass(check.status)}>{check.status}</span>
																	</div>
																	<p class="mt-0.5 text-slate-600 dark:text-slate-300">{check.summary}</p>
																	{#if check.remediation}
																		<p class="mt-0.5 text-slate-500 dark:text-slate-400">
																			{check.remediation}
																		</p>
																	{/if}
																</li>
															{/each}
														</ul>
														<p class="mt-2 text-slate-500 dark:text-slate-400">
															Public DNS checks use the server's configured resolver
															(DMAIL_DOCTOR_DNS_SERVER or /etc/resolv.conf).
														</p>
													</div>
												{/each}
												{#if domainDkimConfirmId === domain.id}
													<div
														class="mt-2 max-w-xl rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
													>
														<p class="font-semibold">Rotate DKIM signing keys for {domain.name}?</p>
														<p class="mt-1 leading-5">
															Dmail will generate new Ed25519/RSA keys, make them active,
															move current active keys to retiring, and delete older
															retiring/retired keys. Publish the new DNS TXT records and keep
															the retiring selector records for at least the DNS TTL/overlap
															window before removing them.
														</p>
														<div class="mt-2 flex flex-wrap gap-2">
															<button
																type="button"
																class="rounded-lg bg-amber-700 px-3 py-1.5 font-semibold text-white hover:bg-amber-800 disabled:cursor-not-allowed disabled:opacity-60"
																disabled={domainDkimBusyId === domain.id}
																onclick={() => void rotateDkim(domain)}
															>
																{domainDkimBusyId === domain.id ? 'Rotating…' : 'Confirm rotate'}
															</button>
															<button
																type="button"
																class="rounded-lg border border-amber-400 px-3 py-1.5 font-semibold text-amber-900 hover:bg-amber-100 disabled:cursor-not-allowed disabled:opacity-60 dark:border-amber-700 dark:text-amber-100 dark:hover:bg-amber-950/60"
																disabled={domainDkimBusyId === domain.id}
																onclick={() => toggleDkimConfirm(domain.id)}
															>
																Cancel
															</button>
														</div>
													</div>
												{/if}
												{#if domainDkimErrors[domain.id]}
													<p
														role="alert"
														class="mt-2 max-w-xl rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
													>
														{domainDkimErrors[domain.id]}
													</p>
												{/if}
												{#each domainDkimRotationList(domain.id) as rotation (rotation.domain.id)}
													<div
														class="mt-2 max-w-xl rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
													>
														<p class="font-semibold">DKIM keys rotated for {rotation.domain.name}.</p>
														<p class="mt-1">
															New active selectors:
															{rotation.new_keys.map((key) => key.selector).join(', ')}
														</p>
														{#if rotation.retiring_keys.length > 0}
															<p class="mt-1">
																Retiring selectors (keep DNS records during overlap):
																{rotation.retiring_keys.map((key) => key.selector).join(', ')}
															</p>
														{/if}
														<p class="mt-1">
															Removed older keys: {rotation.removed_keys}. Update DNS TXT
															records from DNS records above before removing old records.
														</p>
													</div>
												{/each}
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
											<td class="px-3 py-3 align-top">
												{#if domain.catch_all}
													<p class="font-medium text-slate-800 dark:text-slate-200">{domain.catch_all}</p>
												{:else}
													<p class="text-slate-500 dark:text-slate-400">Not set</p>
												{/if}
												<details class="mt-1">
													<summary
														class="cursor-pointer text-xs font-semibold text-blue-700 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-300"
													>
														{domain.catch_all ? 'Change catch-all' : 'Set catch-all'}
													</summary>
													<form
														class="mt-2 flex max-w-sm flex-col gap-2 sm:flex-row sm:items-end"
														onsubmit={(event) => void saveCatchAll(event, domain)}
														novalidate
													>
														<div class="flex-1">
															<label for="catch-all-{domain.id}" class="sr-only">Catch-all address</label>
															<input
																id="catch-all-{domain.id}"
																type="text"
																inputmode="email"
																autocomplete="off"
																autocapitalize="none"
																spellcheck="false"
																placeholder="bounces@{domain.name}"
																bind:value={catchAllDrafts[domain.id]}
																class="{inputClass} mt-0 py-1.5 text-xs"
																disabled={catchAllBusyId === domain.id}
															/>
														</div>
														<button
															type="submit"
															class="{primaryButtonClass} px-3 py-1.5 text-xs"
															disabled={catchAllBusyId === domain.id}
														>
															{catchAllBusyId === domain.id ? 'Saving…' : 'Save'}
														</button>
														{#if domain.catch_all}
															<button
																type="button"
																class="{secondaryButtonClass} px-3 py-1.5 text-xs"
																disabled={catchAllBusyId === domain.id}
																onclick={() => void clearCatchAll(domain)}
															>
																Clear
															</button>
														{/if}
													</form>
													<p class="mt-1 text-[11px] leading-4 text-slate-500 dark:text-slate-400">
														One catch-all per domain. It receives mail for unknown local
														addresses; single-recipient aliases are managed per mailbox below.
													</p>
												</details>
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

														<div class="mt-5 rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-700 dark:bg-slate-900/60">
															<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">
																Alias addresses
															</h3>
															<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
																Aliases deliver mail to this mailbox without a separate account.
															</p>
															{#if aliasError}
																<div
																	role="alert"
																	class="mt-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
																>
																	{aliasError}
																</div>
															{/if}
															{#if aliasSuccess}
																<div
																	role="status"
																	class="mt-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
																>
																	{aliasSuccess}
																</div>
															{/if}
															{#if mailbox.aliases.length === 0}
																<p class="mt-3 text-sm text-slate-600 dark:text-slate-300">
																	No aliases on this mailbox yet.
																</p>
															{:else}
																<ul class="mt-3 divide-y divide-slate-100 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
																	{#each mailbox.aliases as alias (alias.key)}
																		<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
																			<div>
																				<span class="font-medium text-slate-900 dark:text-slate-100">
																					{alias.name}@{domainName(alias.domain_id)}
																				</span>
																				{#if alias.description}
																					<span class="ml-2 text-xs text-slate-500 dark:text-slate-400">
																						{alias.description}
																					</span>
																				{/if}
																			</div>
																			<button
																				type="button"
																				class="rounded-lg border border-red-300 px-2.5 py-1 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
																				disabled={aliasBusy !== null}
																				onclick={() => void removeAlias(mailbox, alias)}
																			>
																				{aliasBusy === alias.key ? 'Removing…' : 'Remove alias'}
																			</button>
																		</li>
																	{/each}
																</ul>
															{/if}
															<form
																class="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4 lg:items-end"
																onsubmit={(event) => void addAlias(event, mailbox)}
																novalidate
															>
																<div>
																	<label for="alias-name-{mailbox.id}" class={labelClass}>Alias name</label>
																	<input
																		id="alias-name-{mailbox.id}"
																		type="text"
																		autocomplete="off"
																		autocapitalize="none"
																		spellcheck="false"
																		placeholder="sales"
																		bind:value={aliasName}
																		class={inputClass}
																		disabled={aliasBusy !== null}
																	/>
																</div>
																<div>
																	<label for="alias-domain-{mailbox.id}" class={labelClass}>Domain</label>
																	<select
																		id="alias-domain-{mailbox.id}"
																		bind:value={aliasDomainId}
																		class={inputClass}
																		disabled={aliasBusy !== null || domains.length === 0}
																	>
																		{#each domains as domain (domain.id)}
																			<option value={domain.id}>{domain.name}</option>
																		{/each}
																	</select>
																</div>
																<div>
																	<label for="alias-description-{mailbox.id}" class={labelClass}>Description (optional)</label>
																	<input
																		id="alias-description-{mailbox.id}"
																		type="text"
																		autocomplete="off"
																		maxlength="200"
																		placeholder="Sales team"
																		bind:value={aliasDescription}
																		class={inputClass}
																		disabled={aliasBusy !== null}
																	/>
																</div>
																<div>
																	<button
																		type="submit"
																		class="{primaryButtonClass} w-full px-4 py-2 text-xs"
																		disabled={aliasBusy !== null || domains.length === 0}
																	>
																		{aliasBusy === 'add' ? 'Adding…' : 'Add alias'}
																	</button>
																</div>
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

				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">
							Mailing lists &amp; distribution groups
						</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							One address that delivers to several recipients. Lists have no mailbox of their
							own; each recipient receives a copy. For a single destination, use a mailbox alias
							above.
						</p>
					</div>

					{#if mailingListsError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{mailingListsError}
						</div>
					{:else}
						{#if listFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{listFormError}
							</div>
						{/if}
						{#if listFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{listFormSuccess}
							</div>
						{/if}
						{#if listActionError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{listActionError}
							</div>
						{/if}
						{#if listActionSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{listActionSuccess}
							</div>
						{/if}

						<form
							class="mt-4 grid gap-4 rounded-2xl border border-slate-200 bg-slate-50 p-5 sm:grid-cols-2 lg:grid-cols-3 dark:border-slate-700 dark:bg-slate-950/40"
							onsubmit={handleCreateMailingList}
							novalidate
						>
							<div>
								<label for="new-list-name" class={labelClass}>List name</label>
								<input
									id="new-list-name"
									type="text"
									autocomplete="off"
									autocapitalize="none"
									spellcheck="false"
									placeholder="team"
									bind:value={newListName}
									class={inputClass}
									disabled={creatingList}
								/>
								<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
									The local part before @, for example team.
								</p>
							</div>
							<div>
								<label for="new-list-domain" class={labelClass}>Domain</label>
								<select
									id="new-list-domain"
									bind:value={newListDomainId}
									class={inputClass}
									disabled={creatingList || domains.length === 0}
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
								<label for="new-list-description" class={labelClass}>Description (optional)</label>
								<input
									id="new-list-description"
									type="text"
									autocomplete="off"
									maxlength="200"
									placeholder="Team announcements"
									bind:value={newListDescription}
									class={inputClass}
									disabled={creatingList}
								/>
							</div>
							<div class="sm:col-span-2">
								<label for="new-list-recipients" class={labelClass}>
									Recipients (one email per line, or comma separated)
								</label>
								<textarea
									id="new-list-recipients"
									rows="3"
									autocomplete="off"
									autocapitalize="none"
									spellcheck="false"
									placeholder={'alice@example.com\nteam@partner.example'}
									bind:value={newListRecipients}
									class={inputClass}
									disabled={creatingList}
								></textarea>
							</div>
							<div class="flex items-end">
								<button
									type="submit"
									class="{primaryButtonClass} w-full"
									disabled={creatingList || domains.length === 0}
								>
									{creatingList ? 'Creating…' : 'Add mailing list'}
								</button>
							</div>
							{#if domains.length === 0}
								<p class="text-xs text-amber-700 sm:col-span-2 lg:col-span-3 dark:text-amber-300">
									Add a domain before creating a mailing list.
								</p>
							{/if}
						</form>

						{#if mailingLists.length === 0}
							<p class="mt-5 text-sm text-slate-600 dark:text-slate-300">
								No mailing lists yet.
							</p>
						{:else}
							<ul class="mt-5 space-y-4">
								{#each mailingLists as list (list.id)}
									<li class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
										<div class="flex flex-wrap items-start justify-between gap-3">
											<div>
												<p class="font-medium text-slate-900 dark:text-slate-100">{list.email}</p>
												{#if list.description}
													<p class="text-xs text-slate-500 dark:text-slate-400">{list.description}</p>
												{/if}
											</div>
											<div class="flex flex-wrap gap-2">
												<button
													type="button"
													class="{secondaryButtonClass} px-3 py-1.5 text-xs"
													aria-expanded={editingListId === list.id}
													disabled={listActionBusy !== null}
													onclick={() => toggleEditMailingList(list)}
												>
													{editingListId === list.id ? 'Close' : 'Edit'}
												</button>
												{#if pendingDeleteListId === list.id}
													<button
														type="button"
														class="inline-flex items-center justify-center rounded-xl border border-red-600 bg-red-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60"
														disabled={listActionBusy !== null}
														onclick={() => void confirmDeleteMailingList(list)}
													>
														{listActionBusy === 'delete' ? 'Deleting…' : 'Confirm delete'}
													</button>
													<button
														type="button"
														class="{secondaryButtonClass} px-3 py-1.5 text-xs"
														disabled={listActionBusy !== null}
														onclick={() => (pendingDeleteListId = null)}
													>
														Cancel
													</button>
												{:else}
													<button
														type="button"
														class="inline-flex items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
														disabled={listActionBusy !== null}
														onclick={() => void confirmDeleteMailingList(list)}
													>
														Delete list
													</button>
												{/if}
											</div>
										</div>
										<div class="mt-3 flex flex-wrap gap-1.5">
											{#each list.recipients as recipient (recipient)}
												<span
													class="rounded-full bg-slate-100 px-2.5 py-1 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-200"
												>
													{recipient}
												</span>
											{/each}
										</div>
										{#if pendingDeleteListId === list.id}
											<p class="mt-2 text-xs text-red-700 dark:text-red-300">
												Deleting removes this address from Stalwart. Recipient mailboxes are not
												affected.
											</p>
										{/if}
										{#if editingListId === list.id}
											<form
												class="mt-4 grid gap-3 rounded-xl bg-slate-50 p-4 sm:grid-cols-2 dark:bg-slate-950/40"
												onsubmit={(event) => void saveMailingList(event, list)}
												novalidate
											>
												<div>
													<label for="edit-list-description-{list.id}" class={labelClass}>
														Description (optional)
													</label>
													<input
														id="edit-list-description-{list.id}"
														type="text"
														autocomplete="off"
														maxlength="200"
														bind:value={editListDescription}
														class={inputClass}
														disabled={listActionBusy !== null}
													/>
												</div>
												<div class="sm:col-span-2">
													<label for="edit-list-recipients-{list.id}" class={labelClass}>
														Recipients (one email per line, or comma separated)
													</label>
													<textarea
														id="edit-list-recipients-{list.id}"
														rows="3"
														autocomplete="off"
														autocapitalize="none"
														spellcheck="false"
														bind:value={editListRecipients}
														class={inputClass}
														disabled={listActionBusy !== null}
													></textarea>
												</div>
												<div class="flex flex-wrap gap-2 sm:col-span-2">
													<button
														type="submit"
														class="{primaryButtonClass} px-4 py-2 text-xs"
														disabled={listActionBusy !== null}
													>
														{listActionBusy === 'update' ? 'Saving…' : 'Save changes'}
													</button>
													<button
														type="button"
														class="{secondaryButtonClass} px-4 py-2 text-xs"
														disabled={listActionBusy !== null}
														onclick={() => (editingListId = null)}
													>
														Cancel
													</button>
												</div>
											</form>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					{/if}
				</section>
			{/if}

			<section id="updates" class="{cardClass} mt-5">
				<div class="flex flex-wrap items-start justify-between gap-3">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Updates</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Check the official GitHub repository for newer stable Dmail releases, review
							release notes and the signed release manifest, configure notify-only or opt-in
							auto-apply within a maintenance window (UTC), and see update history. Dmail never
							talks to Docker Engine: only the host-side dmail-updater service can install an
							update. When the updater is unavailable or a release is manual-only, the panel
							shows manual update instructions and does not attempt an automatic install.
						</p>
					</div>
					{#if isSuperadmin}
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-2 text-xs"
							disabled={updatesChecking}
							onclick={() => void handleCheckUpdates()}
						>
							{updatesChecking ? 'Checking…' : 'Check for updates now'}
						</button>
					{/if}
				</div>

				{#if updatesError}
					<div
						role="alert"
						class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
					>
						{updatesError}
					</div>
				{:else if updates}
					{#if updatesActionError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{updatesActionError}
						</div>
					{/if}
					{#if updatesActionSuccess}
						<div
							role="status"
							class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
						>
							{updatesActionSuccess}
						</div>
					{/if}

					<div class="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
						<div class="rounded-xl border border-slate-200 p-3 dark:border-slate-700">
							<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Running version</p>
							<p class="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">{updates.current_version}</p>
						</div>
						<div class="rounded-xl border border-slate-200 p-3 dark:border-slate-700">
							<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Latest stable release</p>
							<p class="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
								{latestUpdate ? `v${latestUpdate.version}` : 'None known'}
							</p>
							{#if latestUpdate}
								<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
									{latestUpdate.install_ready ? 'Ready to install' : 'Manual update required'}
								</p>
							{:else}
								<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">No newer stable release</p>
							{/if}
						</div>
						<div class="rounded-xl border border-slate-200 p-3 dark:border-slate-700">
							<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Updater service</p>
							<p class="mt-1 text-sm font-semibold {updates.updater.available ? 'text-emerald-700 dark:text-emerald-300' : 'text-amber-700 dark:text-amber-300'}">
								{updates.updater.available ? 'Available' : updates.updater.status === 'unavailable' ? 'Unavailable' : 'Error'}
							</p>
							<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
								{#if updates.updater.version}
									dmail-updater {updates.updater.version}
								{:else if updates.updater.message}
									{updates.updater.message}
								{:else}
									Host-side updater not detected
								{/if}
							</p>
						</div>
						<div class="rounded-xl border border-slate-200 p-3 dark:border-slate-700">
							<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Last check</p>
							<p class="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
								{formatDate(updates.state.last_checked_at)}
							</p>
							<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
								{updates.state.last_check_status ?? 'Never checked'}
								{#if updates.state.backoff_until}
									· backoff until {formatDate(updates.state.backoff_until)}
								{/if}
							</p>
						</div>
					</div>

					{#if updates.state.last_check_error}
						<div
							role="alert"
							class="mt-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs leading-5 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
						>
							Last check problem: {updates.state.last_check_error}
						</div>
					{/if}

					<p class="mt-3 text-xs text-slate-500 dark:text-slate-400">
						Policy: {updates.policy.enabled ? 'enabled' : 'disabled'} ·
						{updates.policy.mode === 'auto_apply' ? 'auto-apply' : 'notify-only'} ·
						check every {updates.policy.check_interval_hours}h ·
						maintenance {String(updates.policy.maintenance_start_hour).padStart(2, '0')}:00–{String(updates.policy.maintenance_end_hour).padStart(2, '0')}:00 UTC
						({updates.maintenance_window_open ? 'window open now' : 'window closed now'})
					</p>

					{#if latestUpdate}
						<div class="mt-5 rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
							<div class="flex flex-wrap items-start justify-between gap-3">
								<div>
									<h3 class="text-sm font-semibold text-slate-950 dark:text-white">
										Dmail {latestUpdate.version} <span class="font-mono text-xs font-normal text-slate-500 dark:text-slate-400">{latestUpdate.tag}</span>
									</h3>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Published {formatDate(latestUpdate.published_at)} ·
										<a
											href={latestUpdate.release_url}
											target="_blank"
											rel="noopener noreferrer"
											class="font-medium text-blue-700 underline underline-offset-2 hover:text-blue-900 dark:text-blue-300 dark:hover:text-blue-200"
										>
											Release notes
										</a>
									</p>
								</div>
								<div class="flex flex-wrap gap-1.5 text-xs">
									<span class={latestUpdate.eligible ? 'rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200' : 'rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-800 dark:bg-amber-950/60 dark:text-amber-200'}>
										{latestUpdate.eligible ? 'Release eligible' : 'Manual-only'}
									</span>
									<span class={latestUpdate.install_ready ? 'rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200' : 'rounded-full bg-slate-100 px-2.5 py-0.5 font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300'}>
										{latestUpdate.install_ready ? 'Updater ready' : 'Install blocked'}
									</span>
								</div>
							</div>

							{#if latestUpdate.notes}
								<div class="mt-3">
									<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Release notes (plain text)</p>
									<pre class="mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap rounded-xl bg-slate-50 p-3 text-xs leading-5 text-slate-700 dark:bg-slate-950/70 dark:text-slate-200">{latestUpdate.notes}</pre>
								</div>
							{/if}

							{#if latestUpdate.manifest}
								<div class="mt-3 rounded-xl bg-slate-50 p-3 dark:bg-slate-950/70">
									<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Verified release manifest</p>
									<dl class="mt-2 grid gap-2 text-xs sm:grid-cols-2">
										<div>
											<dt class="font-medium text-slate-600 dark:text-slate-300">Image digest</dt>
											<dd class="break-all font-mono text-slate-800 dark:text-slate-200">{latestUpdate.manifest.image_digest}</dd>
										</div>
										<div>
											<dt class="font-medium text-slate-600 dark:text-slate-300">Commit</dt>
											<dd class="font-mono text-slate-800 dark:text-slate-200">{latestUpdate.manifest.commit}</dd>
										</div>
										<div>
											<dt class="font-medium text-slate-600 dark:text-slate-300">Tested Stalwart / Compose schema</dt>
											<dd class="text-slate-800 dark:text-slate-200">{latestUpdate.manifest.stalwart.version} / {latestUpdate.manifest.compose_schema}</dd>
										</div>
										<div>
											<dt class="font-medium text-slate-600 dark:text-slate-300">Minimum updater</dt>
											<dd class="text-slate-800 dark:text-slate-200">{latestUpdate.manifest.min_updater_version}</dd>
										</div>
										<div>
											<dt class="font-medium text-slate-600 dark:text-slate-300">Auto-update safe / migration reversible</dt>
											<dd class="text-slate-800 dark:text-slate-200">{latestUpdate.manifest.auto_update_safe ? 'yes' : 'no'} / {latestUpdate.manifest.migration_reversible ? 'yes' : 'no'}</dd>
										</div>
									</dl>
								</div>
							{:else if latestUpdate.ineligibility_reason}
								<div
									role="status"
									class="mt-3 rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs leading-5 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
								>
									{latestUpdate.ineligibility_reason}
								</div>
							{/if}

							{#if isSuperadmin}
								<div class="mt-4 flex flex-wrap items-center gap-3">
									<button
										type="button"
										class="{primaryButtonClass} px-4 py-2 text-xs"
										disabled={updatesApplying || !latestUpdate.install_ready}
										title={latestUpdate.install_ready ? 'Request a verified update through dmail-updater' : (latestUpdate.install_block_reason ?? 'Manual update required')}
										onclick={() => void handleApplyUpdate()}
									>
										{updatesApplying ? 'Requesting update…' : 'Install update'}
									</button>
									<span class="text-xs text-slate-500 dark:text-slate-400">
										{#if latestUpdate.install_ready}
											dmail-updater verifies the manifest, image digest, backup, healthcheck, and rollback.
										{:else}
											{latestUpdate.install_block_reason ?? 'Manual update required.'}
										{/if}
									</span>
								</div>
							{:else}
								<p class="mt-4 text-xs text-slate-500 dark:text-slate-400">
									Only superadmins can change update policy or request updates.
								</p>
							{/if}

							{#if updates.manual_update.required}
								<div
									role="status"
									class="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs leading-5 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
								>
									<p class="font-semibold">Manual update required</p>
									{#if updates.manual_update.reason}
										<p class="mt-1">{updates.manual_update.reason}</p>
									{/if}
									<ol class="mt-2 list-decimal space-y-1 pl-5">
										{#each updates.manual_update.instructions as instruction}
											<li>{instruction}</li>
										{/each}
									</ol>
								</div>
							{:else}
								<details class="mt-4 rounded-xl border border-slate-200 px-4 py-3 text-xs dark:border-slate-700">
									<summary class="cursor-pointer font-semibold text-slate-700 dark:text-slate-200">
										Manual update steps
									</summary>
									<ol class="mt-2 list-decimal space-y-1 pl-5 text-slate-600 dark:text-slate-300">
										{#each updates.manual_update.instructions as instruction}
											<li>{instruction}</li>
										{/each}
									</ol>
								</details>
							{/if}
						</div>
					{:else}
						<p class="mt-4 text-sm text-slate-500 dark:text-slate-400">
							No newer stable release is known yet. Use <strong>Check for updates now</strong> or wait
							for the next scheduled check (only stable releases newer than the running version are
							considered; pre-releases are ignored).
						</p>
					{/if}

					{#if isSuperadmin}
						<form class="mt-5 space-y-5 border-t border-slate-200 pt-5 dark:border-slate-800" onsubmit={handleSaveUpdatePolicy} novalidate>
							{#if updatesFormError}
								<div
									role="alert"
									class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
								>
									{updatesFormError}
								</div>
							{/if}
							{#if updatesFormSuccess}
								<div
									role="status"
									class="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
								>
									{updatesFormSuccess}
								</div>
							{/if}
							<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
								<label class="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
									<input
										id="updates-enabled"
										type="checkbox"
										bind:checked={updatesEnabled}
										class="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
										disabled={updatesSaving}
									/>
									<span>Enable automatic stable-release checks</span>
								</label>
								<div>
									<label for="updates-mode" class={labelClass}>Update mode</label>
									<select
										id="updates-mode"
										bind:value={updatesMode}
										class={inputClass}
										disabled={updatesSaving}
									>
										<option value="notify_only">Notify only (default)</option>
										<option value="auto_apply">Auto-apply eligible updates (opt-in)</option>
									</select>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Auto-apply installs only eligible patch/minor stable releases during the maintenance window when dmail-updater is available.
									</p>
								</div>
								<div>
									<label for="updates-interval" class={labelClass}>Check interval (hours)</label>
									<input
										id="updates-interval"
										type="number"
										min="1"
										max="168"
										step="1"
										bind:value={updatesIntervalHours}
										class={inputClass}
										disabled={updatesSaving}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–168 hours; default 6</p>
								</div>
								<div class="grid grid-cols-2 gap-3">
									<div>
										<label for="updates-start-hour" class={labelClass}>Window start UTC</label>
										<input
											id="updates-start-hour"
											type="number"
											min="0"
											max="23"
											step="1"
											bind:value={updatesStartHour}
											class={inputClass}
											disabled={updatesSaving}
										/>
									</div>
									<div>
										<label for="updates-end-hour" class={labelClass}>Window end UTC</label>
										<input
											id="updates-end-hour"
											type="number"
											min="0"
											max="23"
											step="1"
											bind:value={updatesEndHour}
											class={inputClass}
											disabled={updatesSaving}
										/>
									</div>
								</div>
							</div>
							<p class="text-xs leading-5 text-slate-500 dark:text-slate-400">
								Pre-releases, major versions, releases marked manual-only, Stalwart engine upgrades,
								and releases with irreversible migrations are never installed automatically.
								Maintenance windows may cross midnight UTC; start and end hours must differ.
							</p>
							<div class="flex flex-wrap items-center gap-3">
								<button type="submit" class={primaryButtonClass} disabled={updatesSaving}>
									{updatesSaving ? 'Saving…' : 'Save update policy'}
								</button>
								{#if updates.policy.updated_at}
									<span class="text-xs text-slate-500 dark:text-slate-400">
										Updated {formatDate(updates.policy.updated_at)}
									</span>
								{/if}
							</div>
						</form>
					{/if}

					{#if updates.runs.length > 0}
						<div class="mt-6 border-t border-slate-200 pt-5 dark:border-slate-800">
							<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">Update history</h3>
							<ul class="mt-3 space-y-2">
								{#each updates.runs as run (run.id)}
									<li class="rounded-xl border border-slate-200 px-3.5 py-3 text-xs dark:border-slate-700">
										<div class="flex flex-wrap items-center justify-between gap-2">
											<div class="flex flex-wrap items-center gap-2">
												<span
													class={run.status === 'success'
														? 'rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200'
														: run.status === 'failed' || run.status === 'rolled_back' || run.status === 'rejected'
															? 'rounded-full bg-red-100 px-2.5 py-0.5 font-semibold text-red-800 dark:bg-red-950/60 dark:text-red-200'
															: 'rounded-full bg-blue-100 px-2.5 py-0.5 font-semibold text-blue-800 dark:bg-blue-950/60 dark:text-blue-200'}
												>
													{updateRunStatusLabel(run.status)}
												</span>
												<span class="font-medium text-slate-900 dark:text-slate-100">
													#{run.id} {run.from_version} → {run.to_version}
												</span>
												<span class="text-slate-500 dark:text-slate-400">via {run.trigger}</span>
											</div>
											<span class="text-slate-500 dark:text-slate-400">
												{formatDate(run.started_at)}
											</span>
										</div>
										<p class="mt-1.5 text-slate-500 dark:text-slate-400">
											Duration: {formatBackupDuration(run.duration_ms)} ·
											signature verified: {run.signature_verified ? 'yes' : 'no'}
											{#if run.rollback_attempted}
												· rollback attempted ({run.rollback_succeeded ? 'succeeded' : 'did not succeed'})
											{/if}
										</p>
										{#if run.image_digest}
											<p class="mt-1 break-all font-mono text-slate-500 dark:text-slate-400">{run.image_digest}</p>
										{/if}
										{#if run.error}
											<p class="mt-1.5 leading-5 text-red-700 dark:text-red-300">{run.error}</p>
										{/if}
									</li>
								{/each}
							</ul>
						</div>
					{/if}
				{:else}
					<p class="mt-4 text-sm text-slate-500 dark:text-slate-400">Loading update settings…</p>
				{/if}
			</section>

			{#if isSuperadmin}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Security policy</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Tune admin and mailbox session duration, idle timeout, failed-login lockout,
							and minimum password length. Changes apply to new logins, lockout calculations,
							password creation/change, and the next request's idle-session check; existing
							sessions keep their original absolute expiry until they sign in again. Admin TOTP
							remains mandatory.
						</p>
					</div>
					{#if securityError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{securityError}
						</div>
					{:else if securityPolicy}
						{#if securityFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{securityFormError}
							</div>
						{/if}
						{#if securityFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{securityFormSuccess}
							</div>
						{/if}
						<form class="mt-4 space-y-5" onsubmit={handleSaveSecurityPolicy} novalidate>
							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Admin sessions and lockout
								</legend>
								<div class="mt-2 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<label for="security-admin-session-hours" class={labelClass}>Admin session hours</label>
										<input
											id="security-admin-session-hours"
											type="number"
											min="1"
											max="168"
											step="1"
											bind:value={securityForm.adminSessionHours}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–168 hours</p>
									</div>
									<div>
										<label for="security-admin-idle-minutes" class={labelClass}>Admin idle timeout (minutes)</label>
										<input
											id="security-admin-idle-minutes"
											type="number"
											min="5"
											max="1440"
											step="1"
											bind:value={securityForm.adminIdleMinutes}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">5–1440 minutes</p>
									</div>
									<div>
										<label for="security-admin-max-failed" class={labelClass}>Admin max failed attempts</label>
										<input
											id="security-admin-max-failed"
											type="number"
											min="1"
											max="20"
											step="1"
											bind:value={securityForm.adminMaxFailedAttempts}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–20 attempts</p>
									</div>
									<div>
										<label for="security-admin-lockout-minutes" class={labelClass}>Admin lockout (minutes)</label>
										<input
											id="security-admin-lockout-minutes"
											type="number"
											min="1"
											max="1440"
											step="1"
											bind:value={securityForm.adminLockoutMinutes}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–1440 minutes</p>
									</div>
								</div>
							</fieldset>
							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Mailbox sessions and lockout
								</legend>
								<div class="mt-2 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<label for="security-mailbox-session-hours" class={labelClass}>Mailbox session hours</label>
										<input
											id="security-mailbox-session-hours"
											type="number"
											min="1"
											max="168"
											step="1"
											bind:value={securityForm.mailboxSessionHours}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–168 hours</p>
									</div>
									<div>
										<label for="security-mailbox-idle-minutes" class={labelClass}>Mailbox idle timeout (minutes)</label>
										<input
											id="security-mailbox-idle-minutes"
											type="number"
											min="5"
											max="1440"
											step="1"
											bind:value={securityForm.mailboxIdleMinutes}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">5–1440 minutes</p>
									</div>
									<div>
										<label for="security-mailbox-max-failed" class={labelClass}>Mailbox max failed attempts</label>
										<input
											id="security-mailbox-max-failed"
											type="number"
											min="1"
											max="20"
											step="1"
											bind:value={securityForm.mailboxMaxFailedAttempts}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–20 attempts</p>
									</div>
									<div>
										<label for="security-mailbox-lockout-minutes" class={labelClass}>Mailbox lockout (minutes)</label>
										<input
											id="security-mailbox-lockout-minutes"
											type="number"
											min="1"
											max="1440"
											step="1"
											bind:value={securityForm.mailboxLockoutMinutes}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–1440 minutes</p>
									</div>
								</div>
							</fieldset>
							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Password length
								</legend>
								<div class="mt-2 grid gap-4 sm:grid-cols-2">
									<div>
										<label for="security-min-admin-password" class={labelClass}>Minimum admin password length</label>
										<input
											id="security-min-admin-password"
											type="number"
											min="8"
											max="128"
											step="1"
											bind:value={securityForm.minAdminPasswordLength}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">8–128 characters; applies to new admins, setup, and break-glass resets</p>
									</div>
									<div>
										<label for="security-min-mailbox-password" class={labelClass}>Minimum mailbox password length</label>
										<input
											id="security-min-mailbox-password"
											type="number"
											min="8"
											max="128"
											step="1"
											bind:value={securityForm.minMailboxPasswordLength}
											class={inputClass}
											disabled={securitySaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">8–128 characters; applies to mailbox creation, admin resets, and self-service changes</p>
									</div>
								</div>
							</fieldset>
							<button type="submit" class={primaryButtonClass} disabled={securitySaving}>
								{securitySaving ? 'Saving…' : 'Save security policy'}
							</button>
						</form>
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Antispam settings</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Configure Stalwart's native spam filter thresholds, trusted-sender rules, and
							Dmail-managed blocked/trusted domain lists. Messages at or above the spam
							threshold go to Junk; reject and discard thresholds are disabled at 0. Dmail
							does not include an antivirus scanner.
						</p>
					</div>
					{#if antispamError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{antispamError}
						</div>
					{:else if antispam}
						{#if antispamFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{antispamFormError}
							</div>
						{/if}
						{#if antispamFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{antispamFormSuccess}
							</div>
						{/if}
						<form class="mt-4" onsubmit={handleSaveAntispam} novalidate>
							<label class="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-200">
								<input
									id="antispam-enabled"
									type="checkbox"
									bind:checked={antispamEnabled}
									class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
									disabled={antispamSaving}
								/>
								<span>
									<span class="block font-medium text-slate-900 dark:text-slate-100">Enable spam filter</span>
									<span class="mt-0.5 block text-xs leading-5 text-slate-600 dark:text-slate-300">
										Stalwart evaluates unauthenticated incoming mail with its native rules and
										classifier; per-user Mark spam / Not spam feedback trains the classifier.
									</span>
								</span>
							</label>
							<div class="mt-4 grid gap-4 sm:grid-cols-3">
								<div>
									<label for="antispam-score-spam" class={labelClass}>Spam threshold</label>
									<input
										id="antispam-score-spam"
										type="number"
										min="0.1"
										max="100"
										step="0.1"
										bind:value={antispamScoreSpam}
										class={inputClass}
										disabled={antispamSaving}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Default 5. At or above this score, mail goes to Junk.
									</p>
								</div>
								<div>
									<label for="antispam-score-reject" class={labelClass}>Reject threshold</label>
									<input
										id="antispam-score-reject"
										type="number"
										min="0"
										max="100"
										step="0.1"
										bind:value={antispamScoreReject}
										class={inputClass}
										disabled={antispamSaving}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										0 disables. At or above this score, mail is rejected at SMTP time.
									</p>
								</div>
								<div>
									<label for="antispam-score-discard" class={labelClass}>Discard threshold</label>
									<input
										id="antispam-score-discard"
										type="number"
										min="0"
										max="100"
										step="0.1"
										bind:value={antispamScoreDiscard}
										class={inputClass}
										disabled={antispamSaving}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										0 disables. Rejection takes precedence when both are set.
									</p>
								</div>
							</div>
							<div class="mt-4 grid gap-3 sm:grid-cols-2">
								<label class="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-200">
									<input
										id="antispam-trust-contacts"
										type="checkbox"
										bind:checked={antispamTrustContacts}
										class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
										disabled={antispamSaving}
									/>
									<span>Trust messages from address-book contacts</span>
								</label>
								<label class="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-200">
									<input
										id="antispam-trust-replies"
										type="checkbox"
										bind:checked={antispamTrustReplies}
										class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
										disabled={antispamSaving}
									/>
									<span>Trust replies in conversations the user has sent to</span>
								</label>
							</div>
							<div class="mt-4 grid gap-4 sm:grid-cols-2">
								<div>
									<label for="antispam-blocked-domains" class={labelClass}>
										Blocked domains (one domain or *.domain per line)
									</label>
									<textarea
										id="antispam-blocked-domains"
										rows="5"
										autocomplete="off"
										autocapitalize="none"
										spellcheck="false"
										placeholder={'spam.example\n*.bad.example'}
										bind:value={antispamBlockedDomains}
										class={inputClass}
										disabled={antispamSaving}
									></textarea>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Messages whose sender domain matches are rejected by Stalwart's
										blocked-domains list (up to 100 entries).
									</p>
								</div>
								<div>
									<label for="antispam-trusted-domains" class={labelClass}>
										Trusted domains (one domain or *.domain per line)
									</label>
									<textarea
										id="antispam-trusted-domains"
										rows="5"
										autocomplete="off"
										autocapitalize="none"
										spellcheck="false"
										placeholder={'partner.example\n*.trusted.example'}
										bind:value={antispamTrustedDomains}
										class={inputClass}
										disabled={antispamSaving}
									></textarea>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Adds domains to trusted-domains; authenticated mail from them scores lower and
										skips DNS blocklist checks (up to 100 entries). Max 100 entries per list.
									</p>
								</div>
							</div>
							<button type="submit" class="{primaryButtonClass} mt-4" disabled={antispamSaving}>
								{antispamSaving ? 'Saving…' : 'Save antispam settings'}
							</button>
						</form>
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured && isSuperadmin}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Outbound mail</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Deliver directly to recipient MX servers or send all remote mail through an
							authenticated SMTP relay. Relay passwords are encrypted at rest, passed to
							Stalwart, and never shown again. Only superadmins can change this setting.
						</p>
					</div>
					{#if outboundError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{outboundError}
						</div>
					{:else if outbound}
						{#if outboundFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{outboundFormError}
							</div>
						{/if}
						{#if outboundFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{outboundFormSuccess}
							</div>
						{/if}
						<form class="mt-4" onsubmit={handleSaveOutbound} novalidate>
							<fieldset class="rounded-2xl border border-slate-200 bg-slate-50 p-5 dark:border-slate-700 dark:bg-slate-950/40">
								<legend class="text-sm font-semibold text-slate-900 dark:text-slate-100">Delivery mode</legend>
								<div class="mt-3 grid gap-3 sm:grid-cols-2">
									<label class="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-700 dark:bg-slate-900/60">
										<input
											type="radio"
											name="outbound-mode"
											value="direct"
											bind:group={outboundMode}
											class="mt-1"
											disabled={outboundSaving || outboundTesting}
										/>
										<span>
											<span class="block font-semibold text-slate-900 dark:text-slate-100">Direct delivery</span>
											<span class="mt-1 block text-xs leading-5 text-slate-600 dark:text-slate-300">
												Stalwart looks up each recipient domain's MX records and connects directly on port 25.
											</span>
										</span>
									</label>
									<label class="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-700 dark:bg-slate-900/60">
										<input
											type="radio"
											name="outbound-mode"
											value="relay"
											bind:group={outboundMode}
											class="mt-1"
											disabled={outboundSaving || outboundTesting}
										/>
										<span>
											<span class="block font-semibold text-slate-900 dark:text-slate-100">SMTP relay</span>
											<span class="mt-1 block text-xs leading-5 text-slate-600 dark:text-slate-300">
												Send remote mail through a smart host using TLS. Local domain delivery stays local.
											</span>
										</span>
									</label>
								</div>
							</fieldset>

							{#if outboundMode === 'relay'}
								<div class="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
									<div class="sm:col-span-2 lg:col-span-1">
										<label for="outbound-host" class={labelClass}>Relay host</label>
										<input
											id="outbound-host"
											type="text"
											autocomplete="off"
											autocapitalize="none"
											spellcheck="false"
											placeholder="smtp.provider.example"
											bind:value={outboundHost}
											class={inputClass}
											disabled={outboundSaving || outboundTesting}
										/>
									</div>
									<div>
										<label for="outbound-port" class={labelClass}>Relay port</label>
										<input
											id="outbound-port"
											type="number"
											min="1"
											max="65535"
											step="1"
											bind:value={outboundPort}
											class={inputClass}
											disabled={outboundSaving || outboundTesting}
										/>
									</div>
									<div>
										<label for="outbound-tls" class={labelClass}>TLS mode</label>
										<select
											id="outbound-tls"
											bind:value={outboundTls}
											class={inputClass}
											disabled={outboundSaving || outboundTesting}
										>
											<option value="starttls">STARTTLS (usually port 587)</option>
											<option value="implicit">Implicit TLS (usually port 465)</option>
										</select>
									</div>
									<div>
										<label for="outbound-username" class={labelClass}>Relay username (optional)</label>
										<input
											id="outbound-username"
											type="text"
											autocomplete="off"
											autocapitalize="none"
											spellcheck="false"
											placeholder="relay-user"
											bind:value={outboundUsername}
											class={inputClass}
											disabled={outboundSaving || outboundTesting}
										/>
									</div>
									<div class="sm:col-span-2 lg:col-span-2">
										<label for="outbound-password" class={labelClass}>Relay password</label>
										<input
											id="outbound-password"
											type="password"
											autocomplete="new-password"
											placeholder={outboundPasswordSet
												? 'Leave blank to keep the stored password'
												: 'Required when a relay username is set'}
											bind:value={outboundPassword}
											class={inputClass}
											disabled={outboundSaving || outboundTesting}
										/>
										{#if outboundPasswordSet}
											<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
												A relay password is stored encrypted. Leaving this blank keeps it when the
												relay host, port, TLS mode, and username stay the same.
											</p>
										{/if}
									</div>
								</div>
							{/if}

							{#if outboundTestResult}
								<div
									role={outboundTestResult.ok ? 'status' : 'alert'}
									class={outboundTestResult.ok
										? 'mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200'
										: 'mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200'}
								>
									{outboundTestResult.message}
								</div>
							{/if}

							<div class="mt-4 flex flex-wrap items-center gap-3">
								<button type="submit" class={primaryButtonClass} disabled={outboundSaving || outboundTesting}>
									{outboundSaving ? 'Saving…' : 'Save outbound settings'}
								</button>
								{#if outboundMode === 'relay'}
									<button
										type="button"
										class={secondaryButtonClass}
										disabled={outboundSaving || outboundTesting}
										onclick={() => void handleTestOutbound()}
									>
										{outboundTesting ? 'Testing relay…' : 'Test relay connection'}
									</button>
								{/if}
								{#if outbound.updated_at}
									<span class="text-xs text-slate-500 dark:text-slate-400">
										Updated {formatDate(outbound.updated_at)}
									</span>
								{/if}
							</div>
						</form>
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured && isSuperadmin}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Backup &amp; restore</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Each run saves a consistent Stalwart data-store backup and a Dmail SQLite snapshot
							using the shared backup volume or S3-compatible storage. S3 credentials are encrypted
							at rest and never shown again; only superadmins can change backup settings. See the
							restore runbook in docs/INSTALL.md before relying on backups.
						</p>
					</div>
					{#if backupError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{backupError}
						</div>
					{:else if backup}
						{#if backupFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{backupFormError}
							</div>
						{/if}
						{#if backupFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{backupFormSuccess}
							</div>
						{/if}
						{#if backupRunError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{backupRunError}
							</div>
						{/if}
						<form class="mt-4 space-y-5" onsubmit={handleSaveBackup} novalidate>
							<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
								<div class="sm:col-span-2 lg:col-span-1">
									<label
										for="backup-enabled"
										class="flex items-start gap-3 rounded-xl border border-slate-200 p-3.5 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200"
									>
										<input
											id="backup-enabled"
											type="checkbox"
											bind:checked={backupEnabled}
											class="mt-0.5"
											disabled={backupSaving || backupTesting}
										/>
										<span>
											<span class="block font-medium">Scheduled backups</span>
											<span class="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
												Manual backups still work when this is off.
											</span>
										</span>
									</label>
								</div>
								<div>
									<label for="backup-target" class={labelClass}>Destination</label>
									<select
										id="backup-target"
										bind:value={backupTarget}
										class={inputClass}
										disabled={backupSaving || backupTesting}
									>
										<option value="local">Local shared volume</option>
										<option value="s3">S3-compatible storage</option>
									</select>
								</div>
								<div>
									<label for="backup-schedule-hours" class={labelClass}>Schedule every (hours)</label>
									<input
										id="backup-schedule-hours"
										type="number"
										min="1"
										max="168"
										step="1"
										bind:value={backupScheduleHours}
										class={inputClass}
										disabled={backupSaving || backupTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–168 hours; default 6</p>
								</div>
								<div>
									<label for="backup-retention-count" class={labelClass}>Retention (successful runs)</label>
									<input
										id="backup-retention-count"
										type="number"
										min="1"
										max="365"
										step="1"
										bind:value={backupRetentionCount}
										class={inputClass}
										disabled={backupSaving || backupTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										1–365; older Stalwart + Dmail artifacts are pruned after a successful run
									</p>
								</div>
							</div>

							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Client-side backup encryption
								</legend>
								<label
									for="backup-encryption-enabled"
									class="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-200"
								>
									<input
										id="backup-encryption-enabled"
										type="checkbox"
										bind:checked={backupEncryptionEnabled}
										class="mt-0.5"
										disabled={backupSaving || backupTesting}
									/>
									<span>
										<span class="block font-medium">Encrypt backups before storage</span>
										<span class="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
											Encrypts every Stalwart backup file and Dmail SQLite snapshot with
											ChaCha20-Poly1305 (DMENC1) before writing to the local volume or S3.
											Keep the key somewhere safe outside the server: without it, encrypted
											backups cannot be restored.
										</span>
									</span>
								</label>
								<div class="mt-4 grid gap-4 sm:grid-cols-2">
									<div class="sm:col-span-2">
										<label for="backup-encryption-key" class={labelClass}>Encryption key (64 hex characters)</label>
										<div class="flex flex-wrap gap-2">
											<input
												id="backup-encryption-key"
												type="password"
												autocomplete="new-password"
												autocapitalize="none"
												spellcheck="false"
												placeholder={backupEncryptionKeySet
													? 'Leave blank to keep the stored key'
													: '64 hex characters (openssl rand -hex 32)'}
												bind:value={backupEncryptionKey}
												class="min-w-0 flex-1 {inputClass}"
												disabled={backupSaving || backupTesting}
											/>
											<button
												type="button"
												class={secondaryButtonClass}
												disabled={backupSaving || backupTesting}
												onclick={generateBackupEncryptionKey}
											>
												Generate key
											</button>
										</div>
										{#if backupEncryptionKeySet}
											<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
												A backup encryption key is stored encrypted with the Dmail master key.
												Leaving this blank keeps it. Rotating the key only affects future runs;
												older backups still need the previous key.
											</p>
										{/if}
									</div>
								</div>
							</fieldset>

							{#if backupTarget === 'local'}
								<div class="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs leading-5 text-slate-600 dark:border-slate-700 dark:bg-slate-950/40 dark:text-slate-300">
									Local backups use the shared <code>dmail-backups</code> Docker volume:
									Stalwart writes to <code>/backups/stalwart</code> and Dmail stores SQLite snapshots
									in <code>/backups/dmail</code>. Keep the volume on storage with enough free space for
									the current data plus the retained copies.
								</div>
							{:else}
								<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
									<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
										S3-compatible storage
									</legend>
									<div class="mt-2 grid gap-4 sm:grid-cols-2">
										<div class="sm:col-span-2">
											<label for="backup-s3-endpoint" class={labelClass}>Endpoint URL</label>
											<input
												id="backup-s3-endpoint"
												type="url"
												autocomplete="off"
												autocapitalize="none"
												spellcheck="false"
												placeholder="https://s3.example.com"
												bind:value={backupS3Endpoint}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
											<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
												HTTP(S) endpoint; path-style addressing is used. Do not include a bucket or path here.
											</p>
										</div>
										<div>
											<label for="backup-s3-region" class={labelClass}>Region</label>
											<input
												id="backup-s3-region"
												type="text"
												autocomplete="off"
												autocapitalize="none"
												spellcheck="false"
												placeholder="us-east-1"
												bind:value={backupS3Region}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
										</div>
										<div>
											<label for="backup-s3-bucket" class={labelClass}>Bucket</label>
											<input
												id="backup-s3-bucket"
												type="text"
												autocomplete="off"
												autocapitalize="none"
												spellcheck="false"
												placeholder="dmail-backups"
												bind:value={backupS3Bucket}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
										</div>
										<div>
											<label for="backup-s3-prefix" class={labelClass}>Key prefix</label>
											<input
												id="backup-s3-prefix"
												type="text"
												autocomplete="off"
												autocapitalize="none"
												spellcheck="false"
												placeholder="dmail/"
												bind:value={backupS3Prefix}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
											<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
												Stalwart backups use <code>&lt;prefix&gt;stalwart/</code> and Dmail snapshots use <code>&lt;prefix&gt;dmail/</code>
											</p>
										</div>
										<div>
											<label for="backup-s3-access-key" class={labelClass}>Access key ID</label>
											<input
												id="backup-s3-access-key"
												type="text"
												autocomplete="off"
												autocapitalize="none"
												spellcheck="false"
												bind:value={backupS3AccessKey}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
										</div>
										<div class="sm:col-span-2">
											<label for="backup-s3-secret-key" class={labelClass}>Secret access key</label>
											<input
												id="backup-s3-secret-key"
												type="password"
												autocomplete="new-password"
												placeholder={backupS3SecretSet
													? 'Leave blank to keep the stored secret'
													: 'Required'}
												bind:value={backupS3SecretKey}
												class={inputClass}
												disabled={backupSaving || backupTesting}
											/>
											{#if backupS3SecretSet}
												<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
													A secret key is stored encrypted. Leaving this blank keeps it when testing or saving.
												</p>
											{/if}
										</div>
									</div>
									<p class="mt-3 text-xs leading-5 text-slate-500 dark:text-slate-400">
										The bucket must already exist. Credentials need permission to list the bucket,
										put objects, and delete objects so Dmail can test connectivity and enforce retention.
										S3 backups do not include the <code>.env</code> secrets or master key; store those separately.
									</p>
								</fieldset>
							{/if}

							{#if backupTestResult}
								<div
									role={backupTestResult.ok ? 'status' : 'alert'}
									class={backupTestResult.ok
										? 'rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200'
										: 'rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200'}
								>
									{backupTestResult.message}
								</div>
							{/if}

							<div class="flex flex-wrap items-center gap-3">
								<button
									type="submit"
									class={primaryButtonClass}
									disabled={backupSaving || backupTesting || backupStartingRun}
								>
									{backupSaving ? 'Saving…' : 'Save backup settings'}
								</button>
								{#if backupTarget === 's3'}
									<button
										type="button"
										class={secondaryButtonClass}
										disabled={backupSaving || backupTesting || backupStartingRun}
										onclick={() => void handleTestBackup()}
									>
										{backupTesting ? 'Testing connection…' : 'Test S3 connection'}
									</button>
								{/if}
								<button
									type="button"
									class={secondaryButtonClass}
									disabled={backup.running || backupSaving || backupTesting || backupStartingRun}
									onclick={() => void handleRunBackupNow()}
								>
									{backup.running || backupStartingRun ? 'Backup running…' : 'Backup now'}
								</button>
								{#if backup.settings.updated_at}
									<span class="text-xs text-slate-500 dark:text-slate-400">
										Updated {formatDate(backup.settings.updated_at)}
									</span>
								{/if}
							</div>
						</form>

						<div class="mt-4 grid gap-2 text-xs text-slate-600 dark:text-slate-300 sm:grid-cols-3">
							<p>
								<span class="font-medium text-slate-800 dark:text-slate-100">Last successful backup:</span>
								{formatDate(backup.last_success_at)}
							</p>
							<p>
								<span class="font-medium text-slate-800 dark:text-slate-100">Next scheduled backup:</span>
								{backup.settings.enabled ? formatDate(backup.next_run_at) : 'Disabled'}
							</p>
							<p>
								<span class="font-medium text-slate-800 dark:text-slate-100">Retention:</span>
								keep newest {backup.settings.retention_count} successful run{backup.settings.retention_count === 1 ? '' : 's'}
							</p>
						</div>

						<div class="mt-6 border-t border-slate-200 pt-5 dark:border-slate-800">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">Backup history</h3>
								<span class="text-xs text-slate-500 dark:text-slate-400">Newest first · last 50 runs</span>
							</div>
							{#if backup.runs.length === 0}
								<p class="mt-3 text-sm text-slate-500 dark:text-slate-400">
									No backups have run yet. Use <strong>Backup now</strong> after saving the settings,
									then verify the history shows a successful run.
								</p>
							{:else}
								<ul class="mt-3 space-y-3">
									{#each backup.runs as run (run.id)}
										<li class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
											<div class="flex flex-wrap items-start justify-between gap-3">
												<div class="flex flex-wrap items-center gap-2">
													<span
														class={run.status === 'success'
															? 'rounded-full bg-emerald-100 px-2.5 py-1 text-xs font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200'
															: run.status === 'failed'
																? 'rounded-full bg-red-100 px-2.5 py-1 text-xs font-semibold text-red-800 dark:bg-red-950/60 dark:text-red-200'
																: 'rounded-full bg-amber-100 px-2.5 py-1 text-xs font-semibold text-amber-800 dark:bg-amber-950/60 dark:text-amber-200'}
													>
														{run.status === 'success'
															? 'Success'
															: run.status === 'failed'
																? 'Failed'
																: 'Running'}
													</span>
													<span class="text-sm font-medium text-slate-900 dark:text-slate-100">
														Run #{run.id} · {run.trigger === 'manual' ? 'Manual' : 'Scheduled'} · {run.target === 'local'
															? 'Local'
															: 'S3'}
													</span>
													{#if run.artifact_pruned}
														<span class="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
															Pruned by retention
														</span>
													{/if}
												</div>
												<span class="text-xs text-slate-500 dark:text-slate-400">
													{formatDate(run.started_at)}
												</span>
											</div>
											{#if run.status === 'failed' && run.error}
												<p class="mt-3 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs leading-5 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200">
													{run.error}
												</p>
											{:else if run.status === 'success'}
												<div class="mt-3 grid gap-2 text-xs text-slate-600 dark:text-slate-300 sm:grid-cols-2 lg:grid-cols-4">
													<p>
														<span class="font-medium text-slate-800 dark:text-slate-100">Stalwart backup:</span>
														{run.stalwart_backup_name ?? '—'}
														{run.stalwart_size_bytes !== null ? ` (${formatBytes(run.stalwart_size_bytes)})` : ''}
													</p>
													<p>
														<span class="font-medium text-slate-800 dark:text-slate-100">Dmail snapshot:</span>
														{run.sqlite_backup_name ?? '—'}
														{run.sqlite_size_bytes !== null ? ` (${formatBytes(run.sqlite_size_bytes)})` : ''}
													</p>
													<p>
														<span class="font-medium text-slate-800 dark:text-slate-100">Duration:</span>
														{formatBackupDuration(run.duration_ms)}
													</p>
													<p>
														<span class="font-medium text-slate-800 dark:text-slate-100">Finished:</span>
														{formatDate(run.finished_at)}
													</p>
												</div>
											{:else}
												<p class="mt-3 text-xs text-slate-500 dark:text-slate-400">
													Snapshotting Dmail and waiting for the Stalwart backup task to finish…
												</p>
											{/if}
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}
				</section>
			{/if}

			{#if isSuperadmin}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Failure notifications</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Send alerts to an administrator email address and/or a webhook when a backup fails,
							free disk space is low, the TLS certificate is nearing expiry, the mail queue is
							above its threshold, or Stalwart becomes unreachable. Delivery is retried up to three
							times with a per-event cooldown; payloads contain event metadata only, never email
							content, passwords, or tokens. Webhook redirects are not followed. Dmail cannot
							notify while its own container is stopped, so use an external watchdog for that case.
						</p>
					</div>
					{#if notificationsError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{notificationsError}
						</div>
					{:else if notifications}
						{#if notificationsFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{notificationsFormError}
							</div>
						{/if}
						{#if notificationsFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{notificationsFormSuccess}
							</div>
						{/if}
						<form class="mt-4 space-y-5" onsubmit={handleSaveNotifications} novalidate>
							<div class="grid gap-4 sm:grid-cols-2">
								<label
									for="notifications-enabled"
									class="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3.5 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200"
								>
									<input
										id="notifications-enabled"
										type="checkbox"
										bind:checked={notificationsEnabled}
										class="mt-0.5"
										disabled={notificationsSaving || notificationsTesting}
									/>
									<span>
										<span class="block font-medium">Enable background monitors</span>
										<span class="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
											Checks disk, Stalwart, queue, certificate, and backup failures
										</span>
									</span>
								</label>
								<label
									for="notifications-email-enabled"
									class="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3.5 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200"
								>
									<input
										id="notifications-email-enabled"
										type="checkbox"
										bind:checked={notificationsEmailEnabled}
										class="mt-0.5"
										disabled={notificationsSaving || notificationsTesting}
									/>
									<span>
										<span class="block font-medium">Email administrator</span>
										<span class="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
											Sent through Stalwart's local SMTP listener inside the Compose network
										</span>
									</span>
								</label>
								<label
									for="notifications-webhook-enabled"
									class="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3.5 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200"
								>
									<input
										id="notifications-webhook-enabled"
										type="checkbox"
										bind:checked={notificationsWebhookEnabled}
										class="mt-0.5"
										disabled={notificationsSaving || notificationsTesting}
									/>
									<span>
										<span class="block font-medium">Webhook</span>
										<span class="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
											HTTP POST JSON with optional HMAC-SHA256 signature
										</span>
									</span>
								</label>
							</div>

							<div class="grid gap-4 rounded-2xl border border-slate-200 p-4 dark:border-slate-700 sm:grid-cols-2">
								<div>
									<label for="notifications-email-recipient" class={labelClass}>Administrator email</label>
									<input
										id="notifications-email-recipient"
										type="email"
										autocomplete="off"
										autocapitalize="none"
										spellcheck="false"
										placeholder="admin@example.com"
										bind:value={notificationsEmailRecipient}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
								</div>
								<div>
									<label for="notifications-email-sender" class={labelClass}>From address (optional)</label>
									<input
										id="notifications-email-sender"
										type="email"
										autocomplete="off"
										autocapitalize="none"
										spellcheck="false"
										placeholder="dmail-notifications@mail.example.com"
										bind:value={notificationsEmailSender}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Leave blank to derive from DMAIL_MAIL_HOSTNAME.
									</p>
								</div>
								<div class="sm:col-span-2">
									<label for="notifications-webhook-url" class={labelClass}>Webhook URL</label>
									<input
										id="notifications-webhook-url"
										type="url"
										autocomplete="off"
										autocapitalize="none"
										spellcheck="false"
										placeholder="https://hooks.example.com/dmail"
										bind:value={notificationsWebhookUrl}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										HTTP or HTTPS only; credentials in the URL, link-local targets, and redirects are rejected.
									</p>
								</div>
								<div class="sm:col-span-2">
									<label for="notifications-webhook-secret" class={labelClass}>Webhook signing secret (optional)</label>
									<input
										id="notifications-webhook-secret"
										type="password"
										autocomplete="new-password"
										placeholder={notificationsWebhookSecretSet
											? 'Leave blank to keep the stored signing secret'
											: 'Optional; sent as X-Dmail-Signature: sha256=...'}
										bind:value={notificationsWebhookSecret}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									{#if notificationsWebhookSecretSet}
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
											A signing secret is stored encrypted and is never shown again.
										</p>
									{/if}
								</div>
							</div>

							<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
								<div>
									<label for="notifications-disk-percent" class={labelClass}>Low disk free-space (%)</label>
									<input
										id="notifications-disk-percent"
										type="number"
										min="1"
										max="99"
										step="1"
										bind:value={notificationsDiskPercent}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">Alert when free space is at or below this</p>
								</div>
								<div>
									<label for="notifications-cert-days" class={labelClass}>Certificate expiry (days)</label>
									<input
										id="notifications-cert-days"
										type="number"
										min="1"
										max="90"
										step="1"
										bind:value={notificationsCertDays}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
										Checks DMAIL_MAIL_HOSTNAME on port 993
									</p>
								</div>
								<div>
									<label for="notifications-queue-threshold" class={labelClass}>Queue alert threshold</label>
									<input
										id="notifications-queue-threshold"
										type="number"
										min="1"
										max="100000"
										step="1"
										bind:value={notificationsQueueThreshold}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">Queued message count</p>
								</div>
								<div>
									<label for="notifications-cooldown-minutes" class={labelClass}>Cooldown (minutes)</label>
									<input
										id="notifications-cooldown-minutes"
										type="number"
										min="1"
										max="1440"
										step="1"
										bind:value={notificationsCooldownMinutes}
										class={inputClass}
										disabled={notificationsSaving || notificationsTesting}
									/>
									<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">Minimum gap per event type</p>
								</div>
							</div>

							{#if notificationsTestResult}
								<div
									role={notificationsTestResult.ok ? 'status' : 'alert'}
									class={notificationsTestResult.ok
										? 'rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200'
										: 'rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200'}
								>
									<p class="font-medium">{notificationsTestResult.message}</p>
									<ul class="mt-1 space-y-1 text-xs">
										{#each notificationsTestResult.results as result}
											<li>
												{result.channel}: {result.ok ? 'success' : 'failed'} after {result.attempts} attempt{result.attempts === 1 ? '' : 's'}{#if result.error} — {result.error}{/if}
											</li>
										{/each}
									</ul>
								</div>
							{/if}

							<div class="flex flex-wrap items-center gap-3">
								<button
									type="submit"
									class={primaryButtonClass}
									disabled={notificationsSaving || notificationsTesting}
								>
									{notificationsSaving ? 'Saving…' : 'Save notification settings'}
								</button>
								<button
									type="button"
									class={secondaryButtonClass}
									disabled={notificationsSaving ||
										notificationsTesting ||
										(!notifications.settings.email_enabled &&
											!notifications.settings.webhook_enabled)}
									onclick={() => void handleTestNotifications()}
								>
									{notificationsTesting ? 'Sending test…' : 'Send test notification'}
								</button>
								<span class="text-xs text-slate-500 dark:text-slate-400">
									Test uses the last saved configuration.
								</span>
								{#if notifications.settings.updated_at}
									<span class="text-xs text-slate-500 dark:text-slate-400">
										Updated {formatDate(notifications.settings.updated_at)}
									</span>
								{/if}
							</div>
						</form>

						<div class="mt-6 border-t border-slate-200 pt-5 dark:border-slate-800">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent deliveries</h3>
								<span class="text-xs text-slate-500 dark:text-slate-400">Newest first · last 25 attempts</span>
							</div>
							{#if notifications.deliveries.length === 0}
								<p class="mt-3 text-sm text-slate-500 dark:text-slate-400">
									No notifications have been sent yet. Configure a channel, save, and use
									<strong>Send test notification</strong>.
								</p>
							{:else}
								<ul class="mt-3 space-y-2">
									{#each notifications.deliveries as delivery (delivery.id)}
										<li class="rounded-xl border border-slate-200 px-3.5 py-3 text-xs dark:border-slate-700">
											<div class="flex flex-wrap items-center justify-between gap-2">
												<div class="flex flex-wrap items-center gap-2">
													<span
														class={delivery.status === 'success'
															? 'rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200'
															: 'rounded-full bg-red-100 px-2.5 py-0.5 font-semibold text-red-800 dark:bg-red-950/60 dark:text-red-200'}
													>
														{delivery.status === 'success' ? 'Delivered' : 'Failed'}
													</span>
													<span class="font-medium text-slate-900 dark:text-slate-100">
														{notificationEventLabel(delivery.event_type)}
													</span>
													<span class="text-slate-500 dark:text-slate-400">
														via {delivery.channel} · {delivery.attempts} attempt{delivery.attempts === 1 ? '' : 's'}
													</span>
												</div>
												<span class="text-slate-500 dark:text-slate-400">
													{formatDate(delivery.finished_at)}
												</span>
											</div>
											{#if delivery.error}
												<p class="mt-1.5 leading-5 text-red-700 dark:text-red-300">{delivery.error}</p>
											{/if}
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured && isSuperadmin}
				<section class="{cardClass} mt-5">
					<div>
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Anti-abuse limits</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Limit outbound sending per authenticated mailbox user and sender domain, maximum
							recipients, message size, attachment size, and attachment count. Limits are applied
							to Stalwart's SMTP/Submission pipeline (inbound throttles, RCPT stage, DATA stage,
							and stored-message limits) and to webmail before submission. Public self-registration
							does not exist by design; accounts are created only by signed-in administrators.
						</p>
					</div>
					{#if antiabuseError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{antiabuseError}
						</div>
					{:else if antiabuse}
						{#if antiabuseFormError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{antiabuseFormError}
							</div>
						{/if}
						{#if antiabuseFormSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{antiabuseFormSuccess}
							</div>
						{/if}
						{#if antiabuse.queue_warning}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
							>
								Queue spike warning: {antiabuse.queue_total ?? 0} queued message{antiabuse.queue_total === 1 ? '' : 's'}
								{antiabuse.queue_warning_threshold !== null
									? ` meets or exceeds the notification threshold of ${antiabuse.queue_warning_threshold}`
									: ''}. Check the Mail queue and Failure notifications settings.
							</div>
						{/if}
						<form class="mt-4 space-y-5" onsubmit={handleSaveAntiAbuse} novalidate>
							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Sending rate (per authenticated user / sender domain)
								</legend>
								<div class="mt-2 grid gap-4 sm:grid-cols-2">
									<div>
										<label for="antiabuse-user-rate" class={labelClass}>Max sends per hour per user</label>
										<input
											id="antiabuse-user-rate"
											type="number"
											min="1"
											max="100000"
											step="1"
											bind:value={antiabuseUserRate}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
											1–100000; enforced at MAIL FROM for authenticated SMTP/JMAP sessions (HTTP 452 / 429 rate-limit error)
										</p>
									</div>
									<div>
										<label for="antiabuse-domain-rate" class={labelClass}>Max sends per hour per sender domain</label>
										<input
											id="antiabuse-domain-rate"
											type="number"
											min="1"
											max="100000"
											step="1"
											bind:value={antiabuseDomainRate}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
											1–100000; aggregated across authenticated senders in each domain
										</p>
									</div>
								</div>
							</fieldset>
							<fieldset class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
								<legend class="px-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
									Message and attachment caps
								</legend>
								<div class="mt-2 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<label for="antiabuse-max-recipients" class={labelClass}>Max recipients per message</label>
										<input
											id="antiabuse-max-recipients"
											type="number"
											min="1"
											max="1000"
											step="1"
											bind:value={antiabuseMaxRecipients}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–1000; SMTP RCPT + webmail</p>
									</div>
									<div>
										<label for="antiabuse-message-size" class={labelClass}>Max message size (MB)</label>
										<input
											id="antiabuse-message-size"
											type="number"
											min="1"
											max="100"
											step="1"
											bind:value={antiabuseMessageSize}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–100 MB; SMTP DATA + stored email + webmail</p>
									</div>
									<div>
										<label for="antiabuse-attachment-size" class={labelClass}>Max attachment size (MB)</label>
										<input
											id="antiabuse-attachment-size"
											type="number"
											min="1"
											max="20"
											step="1"
											bind:value={antiabuseAttachmentSize}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–20 MB; cannot exceed message size; webmail total limit too</p>
									</div>
									<div>
										<label for="antiabuse-max-attachments" class={labelClass}>Max attachments</label>
										<input
											id="antiabuse-max-attachments"
											type="number"
											min="1"
											max="50"
											step="1"
											bind:value={antiabuseMaxAttachments}
											class={inputClass}
											disabled={antiabuseSaving}
										/>
										<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">1–50; enforced by webmail compose/drafts</p>
									</div>
								</div>
							</fieldset>
							<div class="grid gap-2 text-xs text-slate-600 dark:text-slate-300 sm:grid-cols-3">
								<p>
									<span class="font-medium text-slate-800 dark:text-slate-100">Queued messages:</span>
									{antiabuse.queue_total === null ? 'Unavailable' : antiabuse.queue_total}
								</p>
								<p>
									<span class="font-medium text-slate-800 dark:text-slate-100">Queue warning threshold:</span>
									{antiabuse.queue_warning_threshold ?? 'Not configured'}
								</p>
								<p>
									<span class="font-medium text-slate-800 dark:text-slate-100">Public registration:</span>
									{antiabuse.public_registration ? 'Enabled' : 'Disabled by design'}
								</p>
							</div>
							<p class="text-xs leading-5 text-slate-500 dark:text-slate-400">
								Stalwart returns temporary 452 errors for throttles and queue limits, 455 for too many
								recipients, and 552 for oversized messages; webmail surfaces rate-limit violations as
								HTTP 429 and size/recipient limits as clear HTTP 400 validation errors. Queue spikes are
								also sent to the failure notification channels when the queue reaches the threshold in
								<strong>Failure notifications</strong>. Note: no antivirus/content scanning is added.
							</p>
							<div class="flex flex-wrap items-center gap-3">
								<button type="submit" class={primaryButtonClass} disabled={antiabuseSaving}>
									{antiabuseSaving ? 'Saving…' : 'Save anti-abuse limits'}
								</button>
								{#if antiabuse.updated_at}
									<span class="text-xs text-slate-500 dark:text-slate-400">
										Updated {formatDate(antiabuse.updated_at)}
									</span>
								{/if}
							</div>
						</form>
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured}
				<section class="{cardClass} mt-5">
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div class="max-w-3xl">
							<h2 class="text-base font-semibold text-slate-950 dark:text-white">Mail queue</h2>
							<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
								Outbound messages waiting for delivery. Inspect recipient errors, retry a message
								after fixing a relay or DNS problem, or cancel delivery. Envelope addresses and
								remote error replies are shown only to signed-in administrators.
							</p>
						</div>
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-2 text-xs"
							disabled={queueBusyId !== null}
							onclick={() => void loadQueue()}
						>
							Refresh queue
						</button>
					</div>

					<form class="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end" onsubmit={handleSearchQueue} novalidate>
						<div class="flex-1">
							<label for="queue-search" class={labelClass}>Search queue</label>
							<input
								id="queue-search"
								type="search"
								autocomplete="off"
								placeholder="Sender or recipient, for example alice@example.com"
								bind:value={queueSearch}
								class={inputClass}
							/>
						</div>
						<button type="submit" class="{secondaryButtonClass} shrink-0" disabled={queueBusyId !== null}>
							Search queue
						</button>
					</form>

					{#if queueError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{queueError}
						</div>
					{:else}
						{#if queueActionError}
							<div
								role="alert"
								class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
							>
								{queueActionError}
							</div>
						{/if}
						{#if queueActionSuccess}
							<div
								role="status"
								class="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
							>
								{queueActionSuccess}
							</div>
						{/if}
						{#if queueItems.length === 0}
							<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">
								{queueSearch.trim() ? 'No queued messages match this search.' : 'The outbound queue is empty.'}
							</p>
						{:else}
							<p class="mt-4 text-xs text-slate-500 dark:text-slate-400">
								Showing {queueItems.length} of {queueTotal} queued message{queueTotal === 1 ? '' : 's'}.
							</p>
							<ul class="mt-3 space-y-4">
								{#each queueItems as message (message.id)}
									<li class="rounded-2xl border border-slate-200 p-4 dark:border-slate-700">
										<div class="flex flex-wrap items-start justify-between gap-3">
											<div class="min-w-0">
												<p class="break-all font-medium text-slate-900 dark:text-slate-100">
													From {message.return_path || 'unknown sender'}
												</p>
												<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
													Queued {formatDate(message.created_at)} · {formatBytes(message.size)}
													{#if message.priority !== 0}
														· priority {message.priority}
													{/if}
													{#if message.next_retry}
														· next attempt {formatDate(message.next_retry)}
													{/if}
												</p>
											</div>
											<div class="flex flex-wrap gap-2">
												<button
													type="button"
													class="{secondaryButtonClass} px-3 py-1.5 text-xs"
													disabled={queueBusyId !== null}
													onclick={() => void handleRetryQueueMessage(message)}
												>
													{queueBusyId === message.id ? 'Working…' : 'Retry delivery'}
												</button>
												{#if queueConfirmDeleteId === message.id}
													<button
														type="button"
														class="inline-flex items-center justify-center rounded-xl border border-red-600 bg-red-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60"
														disabled={queueBusyId !== null}
														onclick={() => void handleDeleteQueueMessage(message)}
													>
														{queueBusyId === message.id ? 'Deleting…' : 'Confirm delete'}
													</button>
													<button
														type="button"
														class="{secondaryButtonClass} px-3 py-1.5 text-xs"
														disabled={queueBusyId !== null}
														onclick={() => (queueConfirmDeleteId = null)}
													>
														Cancel
													</button>
												{:else}
													<button
														type="button"
														class="inline-flex items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
														disabled={queueBusyId !== null}
														onclick={() => void handleDeleteQueueMessage(message)}
													>
														Delete message
													</button>
												{/if}
											</div>
										</div>
										{#if queueConfirmDeleteId === message.id}
											<p class="mt-2 text-xs text-red-700 dark:text-red-300">
												Deleting cancels delivery for every recipient of this message. This cannot be
												undone from Dmail.
											</p>
										{/if}
										<ul class="mt-3 space-y-2">
											{#each message.recipients as recipient (recipient.address)}
												<li class="rounded-xl bg-slate-50 px-3 py-2 text-sm dark:bg-slate-950/40">
													<div class="flex flex-wrap items-center justify-between gap-2">
														<span class="break-all font-medium text-slate-800 dark:text-slate-200">
															{recipient.address}
														</span>
														<span class={queueStatusClass(recipient.status)}>
															{queueStatusLabel(recipient.status)}
														</span>
													</div>
													<p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
														Attempts: {recipient.retry_count}
														{#if recipient.queue_name}
															· queue {recipient.queue_name}
														{/if}
														{#if recipient.retry_due}
															· next attempt {formatDate(recipient.retry_due)}
														{/if}
													</p>
													{#if recipient.last_error}
														<p class="mt-1 break-words text-xs text-red-700 dark:text-red-300">
															{recipient.last_error}
														</p>
													{/if}
												</li>
											{/each}
										</ul>
									</li>
								{/each}
							</ul>
						{/if}
					{/if}
				</section>
			{/if}

			{#if overview?.stalwart_configured}
				<section class="{cardClass} mt-5">
					<div class="max-w-3xl">
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Server and delivery logs</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Search recent Stalwart server and delivery events. Logs may contain envelope addresses
							and delivery errors, but not message bodies. Treat them as administrator-sensitive.
						</p>
					</div>

					<form class="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end" onsubmit={handleSearchLogs} novalidate>
						<div class="flex-1">
							<label for="log-search" class={labelClass}>Search logs</label>
							<input
								id="log-search"
								type="search"
								autocomplete="off"
								maxlength="100"
								placeholder="queueId, delivery, relay, error…"
								bind:value={logsSearch}
								class={inputClass}
								disabled={logsLoading}
							/>
						</div>
						<div class="sm:w-52">
							<label for="log-level" class={labelClass}>Log level</label>
							<select id="log-level" bind:value={logsLevel} class={inputClass} disabled={logsLoading}>
								<option value="">All levels</option>
								<option value="error">Error</option>
								<option value="warn">Warning</option>
								<option value="info">Info</option>
								<option value="debug">Debug</option>
								<option value="trace">Trace</option>
							</select>
						</div>
						<button type="submit" class="{secondaryButtonClass} shrink-0" disabled={logsLoading}>
							{logsLoading ? 'Searching…' : 'Search logs'}
						</button>
					</form>

					{#if logsError}
						<div
							role="alert"
							class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{logsError}
						</div>
					{:else if logEntries.length === 0}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">
							{logsLoading ? 'Loading logs…' : 'No log entries match.'}
						</p>
					{:else}
						<ul class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
							{#each logEntries as entry (entry.id)}
								<li class="py-3">
									<div class="flex flex-wrap items-center gap-2">
										<span class={logLevelClass(entry.level)}>{entry.level}</span>
										<span class="font-mono text-xs text-slate-700 dark:text-slate-300">{entry.event}</span>
										<span class="text-xs text-slate-500 dark:text-slate-400">
											{formatDate(entry.timestamp)}
										</span>
									</div>
									<p class="mt-1.5 break-words whitespace-pre-wrap font-mono text-xs leading-5 text-slate-600 dark:text-slate-300">
										{entry.details}
									</p>
								</li>
							{/each}
						</ul>
					{/if}
					<p class="mt-4 text-xs text-slate-500 dark:text-slate-400">
						Stalwart rotates log files daily. Dmail returns only the newest 50 matching entries.
					</p>
				</section>
			{/if}

			<section class="{cardClass} mt-5">
				<div class="flex flex-wrap items-start justify-between gap-3">
					<div class="max-w-3xl">
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Dmail Doctor</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Non-destructive checks for the Stalwart API, DNS records (A/AAAA, MX, SPF, DKIM,
							DMARC, PTR), mail ports, TLS expiry, clock, disk, and memory. Secrets and message
							content are never included. The diagnostics bundle adds redacted Dmail/Stalwart
							logs, system info, the Doctor report, and recent audit summaries for bug reports.
						</p>
					</div>
					<div class="flex flex-wrap gap-2">
						<button
							type="button"
							class="{primaryButtonClass} px-4 py-2 text-xs"
							disabled={doctorLoading}
							onclick={() => void runDoctor()}
						>
							{doctorLoading ? 'Running checks…' : 'Run Dmail Doctor'}
						</button>
						<a
							href="/api/v1/admin/diagnostics"
							download
							class="{secondaryButtonClass} px-4 py-2 text-xs"
						>
							Download diagnostics bundle
						</a>
						{#if doctorReport}
							<button
								type="button"
								class="{secondaryButtonClass} px-4 py-2 text-xs"
								onclick={() => void copyDoctorReport()}
							>
								{doctorCopied ? 'Copied' : 'Copy report'}
							</button>
						{/if}
					</div>
				</div>
				{#if doctorError}
					<div
						role="alert"
						class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
					>
						{doctorError}
					</div>
				{/if}
				{#if doctorReport}
					<div class="mt-4 flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm dark:border-slate-700 dark:bg-slate-950/40">
						<span class={doctorStatusClass(doctorReport.summary.status as DoctorCheck['status'])}>
							{doctorReport.summary.status}
						</span>
						<span class="text-slate-700 dark:text-slate-200">
							{doctorReport.summary.ok} ok · {doctorReport.summary.warning} warning · {doctorReport.summary.error} error · {doctorReport.summary.skipped} skipped
						</span>
						<span class="text-xs text-slate-500 dark:text-slate-400">
							Generated {formatDate(doctorReport.generated_at)}
						</span>
					</div>
					<ul class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
						{#each doctorReport.checks as check (check.id)}
							<li class="py-3">
								<div class="flex flex-wrap items-start justify-between gap-2">
									<div class="min-w-0">
										<p class="text-sm font-medium text-slate-900 dark:text-slate-100">
											{check.title}
											<span class="ml-1 text-xs font-normal text-slate-500 dark:text-slate-400">
												{check.category}
											</span>
										</p>
										<p class="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
											{check.summary}
										</p>
										{#if check.detail}
											<p class="mt-1 break-words text-xs text-slate-500 dark:text-slate-400">
												{check.detail}
											</p>
										{/if}
										{#if check.remediation}
											<p class="mt-1 text-xs text-blue-700 dark:text-blue-300">
												Fix: {check.remediation}
											</p>
										{/if}
									</div>
									<span class="{doctorStatusClass(check.status)} w-fit shrink-0">
										{check.status}
									</span>
								</div>
							</li>
						{/each}
					</ul>
				{:else if !doctorLoading && !doctorError}
					<p class="mt-4 text-sm text-slate-500 dark:text-slate-400">
						Run the checks, or use <code class="font-mono text-xs">dmail doctor --json</code> in
						the Dmail container.
					</p>
				{/if}
			</section>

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
							Antispam controls and DNS record verification helpers
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Backups to S3-compatible storage and failure notifications
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Webmail and self-service for mailbox users
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Verified automatic updates with the host-side updater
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
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">Security audit log</h2>
						<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
							Search, filter, and export sign-in, admin, mailbox, backup, update, DNS, and DKIM
							events. Exports use the active filters (max 10,000 events) and are audited.
						</p>
					</div>
					<div class="flex flex-wrap items-center gap-2">
						<a
							href={auditExportUrl('csv')}
							download
							class="{secondaryButtonClass} px-3 py-2 text-xs"
						>
							Export CSV
						</a>
						<a
							href={auditExportUrl('json')}
							download
							class="{secondaryButtonClass} px-3 py-2 text-xs"
						>
							Export JSON
						</a>
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-2 text-xs"
							disabled={auditLoading || dashboardLoading}
							onclick={() => void loadAuditLogs()}
						>
							{auditLoading ? 'Refreshing…' : 'Refresh'}
						</button>
					</div>
				</div>
				<form
					class="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_10rem_11rem_auto] sm:items-end"
					onsubmit={(event) => void applyAuditFilters(event)}
				>
					<div>
						<label for="audit-search" class={labelClass}>Search</label>
						<input
							id="audit-search"
							name="audit-search"
							type="search"
							autocomplete="off"
							placeholder="Action, actor, target, or metadata"
							bind:value={auditSearch}
							disabled={auditLoading}
							class={inputClass}
						/>
					</div>
					<div>
						<label for="audit-result" class={labelClass}>Result</label>
						<select
							id="audit-result"
							value={auditResult}
							onchange={(event) => void changeAuditResult(event)}
							disabled={auditLoading}
							class={inputClass}
						>
							<option value="">All results</option>
							<option value="success">Success</option>
							<option value="failed">Failed</option>
							<option value="failure">Failure only</option>
						</select>
					</div>
					<div>
						<label for="audit-actor" class={labelClass}>Actor</label>
						<select
							id="audit-actor"
							value={auditActor}
							onchange={(event) => void changeAuditActor(event)}
							disabled={auditLoading}
							class={inputClass}
						>
							<option value="">All actors</option>
							<option value="admin">Administrator</option>
							<option value="mailbox">Mailbox user</option>
							<option value="system">Dmail</option>
							<option value="break_glass">Break-glass CLI</option>
							<option value="anonymous">Unauthenticated</option>
						</select>
					</div>
					<div class="flex gap-2">
						<button
							type="submit"
							class="{primaryButtonClass} px-3 py-2 text-xs"
							disabled={auditLoading}
						>
							Apply filters
						</button>
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-2 text-xs"
							disabled={auditLoading}
							onclick={() => void clearAuditFilters()}
						>
							Clear
						</button>
					</div>
				</form>
				{#if isSuperadmin}
					<form
						class="mt-4 flex flex-wrap items-end gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-950/40"
						onsubmit={(event) => void saveAuditRetention(event)}
					>
						<div>
							<label for="audit-retention" class={labelClass}>Audit retention (days)</label>
							<input
								id="audit-retention"
								type="number"
								min="1"
								max="3650"
								step="1"
								bind:value={auditRetentionDraft}
								disabled={auditSettingsSaving}
								class="{inputClass} w-32"
							/>
						</div>
						<button
							type="submit"
							class="{primaryButtonClass} px-3 py-2 text-xs"
							disabled={auditSettingsSaving}
						>
							{auditSettingsSaving ? 'Saving…' : 'Save retention'}
						</button>
						{#if auditSettings}
							<p class="pb-2 text-xs text-slate-500 dark:text-slate-400">
								Current: {auditSettings.retention_days} days · updated
								{formatDate(auditSettings.updated_at)}
							</p>
						{/if}
					</form>
					{#if auditSettingsError}
						<p
							role="alert"
							class="mt-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
						>
							{auditSettingsError}
						</p>
					{/if}
					{#if auditSettingsSuccess}
						<p
							role="status"
							class="mt-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
						>
							{auditSettingsSuccess}
						</p>
					{/if}
				{/if}
				{#if auditError}
					<div
						role="alert"
						class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
					>
						{auditError}
					</div>
				{/if}
				<div class="mt-4 flex flex-wrap items-center justify-between gap-2">
					<p class="text-xs text-slate-500 dark:text-slate-400">
						Showing {auditRangeStart}–{auditRangeEnd} of {auditTotal} audit events
						{#if auditSearch.trim() || auditResult || auditActor}
							· filtered
						{/if}
					</p>
					<div class="flex items-center gap-2">
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-1.5 text-xs disabled:cursor-not-allowed disabled:opacity-50"
							disabled={!auditHasPrevious || auditLoading}
							onclick={() => void changeAuditPage(auditOffset - AUDIT_PAGE_SIZE)}
						>
							Previous
						</button>
						<button
							type="button"
							class="{secondaryButtonClass} px-3 py-1.5 text-xs disabled:cursor-not-allowed disabled:opacity-50"
							disabled={!auditHasNext || auditLoading}
							onclick={() => void changeAuditPage(auditOffset + AUDIT_PAGE_SIZE)}
						>
							Next
						</button>
					</div>
				</div>
				{#if auditLogs.length === 0 && !auditLoading}
					<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">
						No audit events match these filters.
					</p>
				{:else}
					<ul class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
						{#each auditLogs as entry (entry.id)}
							<li class="flex flex-col gap-1 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
								<div class="min-w-0">
									<p class="text-sm font-medium text-slate-900 dark:text-slate-100">
										{actionLabel(entry.action)}
										{#if entry.target_type}
											<span class="font-normal text-slate-500 dark:text-slate-400">
												· {entry.target_type}{#if entry.target_id} {entry.target_id}{/if}
											</span>
										{/if}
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
				{/if}
			</section>
		{/if}
	</main>
</div>
