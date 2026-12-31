import { apiRequest } from './api';

export type Overview = {
	version: string;
	build_commit: string;
	setup_completed: boolean;
	stalwart_configured: boolean;
	admin_count: number;
	active_admin_count: number;
	audit_event_count: number;
};

export type Domain = {
	id: string;
	name: string;
	enabled: boolean;
	description: string | null;
	aliases: string[];
	catch_all: string | null;
	created_at: string | null;
	dns_zone_file: string | null;
};

export type DomainListResponse = {
	items: Domain[];
};

export type DomainDnsCheckResponse = {
	domain_id: string;
	domain: string;
	generated_at: string;
	summary: {
		status: string;
		ok: number;
		warning: number;
		error: number;
		skipped: number;
	};
	checks: DoctorCheck[];
};

export type DkimSignatureInfo = {
	id: string;
	selector: string;
	key_type: string;
	stage: string;
	created_at: string | null;
};

export type DkimRotationResponse = {
	domain: Domain;
	new_keys: DkimSignatureInfo[];
	retiring_keys: DkimSignatureInfo[];
	removed_keys: number;
};

export type MailboxAlias = {
	key: string;
	name: string;
	domain_id: string;
	description: string | null;
	enabled: boolean;
};

export type Mailbox = {
	id: string;
	name: string;
	email: string;
	domain_id: string;
	description: string | null;
	active: boolean;
	used_disk_quota: number;
	max_disk_quota: number | null;
	aliases: MailboxAlias[];
	created_at: string | null;
};

export type MailboxListResponse = {
	items: Mailbox[];
};

export type MailingList = {
	id: string;
	name: string;
	email: string;
	domain_id: string;
	description: string | null;
	recipients: string[];
};

export type MailingListListResponse = {
	items: MailingList[];
};

export type CreateMailingListInput = {
	name: string;
	domain_id: string;
	description?: string;
	recipients: string[];
};

export type UpdateMailingListInput = {
	description?: string;
	recipients?: string[];
};

export type CreateMailboxInput = {
	name: string;
	domain_id: string;
	password: string;
	description?: string;
	quota_mb?: number;
};

export type AdminListItem = {
	id: number;
	email: string;
	name: string;
	role: string;
	is_active: boolean;
	totp_enabled: boolean;
	created_at: string;
	last_login_at: string | null;
};

export type AdminListResponse = {
	items: AdminListItem[];
};

export type AuditLogItem = {
	id: number;
	actor_type: string;
	actor_id: number | null;
	action: string;
	target_type: string | null;
	target_id: string | null;
	result: string;
	metadata: string | null;
	created_at: string;
};

export type AuditLogResponse = {
	items: AuditLogItem[];
	total: number;
	limit: number;
	offset: number;
};

export type AuditSettings = {
	retention_days: number;
	updated_at: string | null;
};

export type SecurityPolicy = {
	admin_session_hours: number;
	admin_idle_minutes: number;
	admin_max_failed_attempts: number;
	admin_lockout_minutes: number;
	mailbox_session_hours: number;
	mailbox_idle_minutes: number;
	mailbox_max_failed_attempts: number;
	mailbox_lockout_minutes: number;
	min_admin_password_length: number;
	min_mailbox_password_length: number;
	updated_at: string | null;
};

export type AntiAbuseSettings = {
	max_sends_per_hour_per_user: number;
	max_sends_per_hour_per_domain: number;
	max_recipients: number;
	max_message_size_mb: number;
	max_attachment_size_mb: number;
	max_attachments: number;
	updated_at: string | null;
	queue_total: number | null;
	queue_warning_threshold: number | null;
	queue_warning: boolean;
	public_registration: boolean;
};

export type UpdateAntiAbuseInput = {
	max_sends_per_hour_per_user: number;
	max_sends_per_hour_per_domain: number;
	max_recipients: number;
	max_message_size_mb: number;
	max_attachment_size_mb: number;
	max_attachments: number;
};

export type NotificationSettings = {
	enabled: boolean;
	email_enabled: boolean;
	email_recipient: string | null;
	email_sender: string | null;
	webhook_enabled: boolean;
	webhook_url: string | null;
	webhook_secret_set: boolean;
	disk_low_percent: number;
	certificate_expiry_days: number;
	queue_high_threshold: number;
	cooldown_minutes: number;
	updated_at: string | null;
};

export type NotificationDelivery = {
	id: number;
	event_type: string;
	channel: 'email' | 'webhook';
	status: 'success' | 'failed';
	attempts: number;
	error: string | null;
	created_at: string;
	finished_at: string;
};

export type NotificationState = {
	event_type: string;
	last_notified_at: string;
	last_status: 'success' | 'failed';
	last_error: string | null;
};

export type NotificationDashboard = {
	settings: NotificationSettings;
	deliveries: NotificationDelivery[];
	states: NotificationState[];
};

export type UpdateNotificationsInput = {
	enabled: boolean;
	email_enabled: boolean;
	email_recipient?: string;
	email_sender?: string;
	webhook_enabled: boolean;
	webhook_url?: string;
	webhook_secret?: string;
	disk_low_percent: number;
	certificate_expiry_days: number;
	queue_high_threshold: number;
	cooldown_minutes: number;
};

export type NotificationChannelResult = {
	channel: string;
	ok: boolean;
	attempts: number;
	error: string | null;
};

export type NotificationTestResult = {
	ok: boolean;
	message: string;
	results: NotificationChannelResult[];
};

export type BackupTarget = 'local' | 's3';

export type BackupSettings = {
	enabled: boolean;
	target: BackupTarget;
	schedule_hours: number;
	retention_count: number;
	s3_endpoint: string | null;
	s3_region: string;
	s3_bucket: string | null;
	s3_prefix: string;
	s3_access_key: string | null;
	s3_secret_key_set: boolean;
	encryption_enabled: boolean;
	encryption_key_set: boolean;
	updated_at: string | null;
};

export type BackupRun = {
	id: number;
	trigger: 'manual' | 'schedule';
	target: BackupTarget;
	status: 'running' | 'success' | 'failed';
	started_at: string;
	finished_at: string | null;
	duration_ms: number | null;
	stalwart_backup_name: string | null;
	sqlite_backup_name: string | null;
	stalwart_size_bytes: number | null;
	sqlite_size_bytes: number | null;
	error: string | null;
	artifact_pruned: boolean;
};

export type BackupDashboard = {
	settings: BackupSettings;
	runs: BackupRun[];
	running: boolean;
	last_success_at: string | null;
	next_run_at: string | null;
};

export type UpdateBackupInput = {
	enabled: boolean;
	target: BackupTarget;
	schedule_hours: number;
	retention_count: number;
	s3_endpoint?: string;
	s3_region?: string;
	s3_bucket?: string;
	s3_prefix?: string;
	s3_access_key?: string;
	s3_secret_key?: string;
	encryption_enabled?: boolean;
	encryption_key?: string;
};

export type BackupTestInput = {
	s3_endpoint?: string;
	s3_region?: string;
	s3_bucket?: string;
	s3_access_key?: string;
	s3_secret_key?: string;
};

export type BackupTestResult = {
	ok: boolean;
	message: string;
};

export type UpdateMode = 'notify_only' | 'auto_apply';

export type UpdatePolicy = {
	enabled: boolean;
	mode: UpdateMode;
	check_interval_hours: number;
	maintenance_start_hour: number;
	maintenance_end_hour: number;
	updated_at: string | null;
};

export type UpdatePolicyInput = {
	enabled: boolean;
	mode: UpdateMode;
	check_interval_hours: number;
	maintenance_start_hour: number;
	maintenance_end_hour: number;
};

export type UpdateManifest = {
	schema_version: number;
	product: string;
	version: string;
	tag: string;
	commit: string;
	image: string;
	image_digest: string;
	min_updater_version: string;
	compose_schema: number;
	stalwart: {
		version: string;
		image: string;
		digest: string;
	};
	auto_update_safe: boolean;
	migration_reversible: boolean;
};

export type UpdateRelease = {
	version: string;
	tag: string;
	name: string;
	release_url: string;
	published_at: string | null;
	notes: string;
	manifest: UpdateManifest | null;
	eligible: boolean;
	ineligibility_reason: string | null;
	install_ready: boolean;
	install_block_reason: string | null;
};

export type UpdateStateInfo = {
	last_checked_at: string | null;
	last_check_status: string | null;
	last_check_error: string | null;
	backoff_until: string | null;
	notified_version: string | null;
	banner_dismissed_version: string | null;
	updated_at: string | null;
};

export type UpdateUpdaterStatus = {
	available: boolean;
	status: string;
	version: string | null;
	protocol: number | null;
	busy: boolean | null;
	message: string | null;
};

export type UpdateManualInfo = {
	required: boolean;
	reason: string | null;
	instructions: string[];
};

export type UpdateBannerInfo = {
	visible: boolean;
	version: string | null;
};

export type UpdateRunItem = {
	id: number;
	from_version: string;
	to_version: string;
	trigger: string;
	status: string;
	image_digest: string | null;
	signature_verified: boolean;
	rollback_attempted: boolean;
	rollback_succeeded: boolean | null;
	started_at: string;
	finished_at: string | null;
	duration_ms: number | null;
	error: string | null;
	created_by: number | null;
};

export type UpdateDashboard = {
	current_version: string;
	update_available: boolean;
	maintenance_window_open: boolean;
	banner: UpdateBannerInfo;
	policy: UpdatePolicy;
	state: UpdateStateInfo;
	latest: UpdateRelease | null;
	updater: UpdateUpdaterStatus;
	manual_update: UpdateManualInfo;
	runs: UpdateRunItem[];
};

export type AntispamSettings = {
	enabled: boolean;
	score_spam: number;
	score_reject: number;
	score_discard: number;
	trust_contacts: boolean;
	trust_replies: boolean;
	blocked_domains: string[];
	trusted_domains: string[];
};

export type OutboundSettings = {
	mode: 'direct' | 'relay';
	relay_host: string | null;
	relay_port: number;
	relay_tls: 'starttls' | 'implicit';
	relay_username: string | null;
	relay_password_set: boolean;
	updated_at: string | null;
};

export type UpdateOutboundInput = {
	mode: 'direct' | 'relay';
	relay_host?: string;
	relay_port?: number;
	relay_tls?: 'starttls' | 'implicit';
	relay_username?: string;
	relay_password?: string;
};

export type OutboundTestResult = {
	ok: boolean;
	message: string;
	tls: boolean;
	authenticated: boolean;
	mechanism?: string;
};

export type LogEntry = {
	id: string;
	timestamp: string;
	level: string;
	event: string;
	details: string;
};

export type LogListResponse = {
	items: LogEntry[];
	limit: number;
};

export type QueuedRecipient = {
	address: string;
	status: string;
	retry_count: number;
	retry_due: string | null;
	next_notify: string | null;
	queue_name: string | null;
	last_error: string | null;
};

export type QueuedMessage = {
	id: string;
	created_at: string | null;
	next_retry: string | null;
	return_path: string;
	size: number;
	priority: number;
	recipients: QueuedRecipient[];
};

export type QueuedMessagePage = {
	total: number;
	items: QueuedMessage[];
};

export type DoctorCheckStatus = 'ok' | 'warning' | 'error' | 'skipped';

export type DoctorCheck = {
	id: string;
	category: string;
	title: string;
	status: DoctorCheckStatus;
	summary: string;
	detail?: string;
	remediation?: string;
};

export type DoctorReport = {
	generated_at: string;
	summary: {
		status: string;
		ok: number;
		warning: number;
		error: number;
		skipped: number;
	};
	checks: DoctorCheck[];
};

export type CreateAdminInput = {
	name: string;
	email: string;
	password: string;
	role: 'admin' | 'superadmin';
};

export function fetchOverview(): Promise<Overview> {
	return apiRequest<Overview>('/api/v1/admin/overview');
}

export function fetchAdmins(): Promise<AdminListResponse> {
	return apiRequest<AdminListResponse>('/api/v1/admin/admins');
}

export function createAdmin(input: CreateAdminInput): Promise<AdminListItem> {
	return apiRequest<AdminListItem>('/api/v1/admin/admins', {
		method: 'POST',
		body: input
	});
}

export function fetchDomains(): Promise<DomainListResponse> {
	return apiRequest<DomainListResponse>('/api/v1/admin/domains');
}

export function checkDomainDns(id: string): Promise<DomainDnsCheckResponse> {
	return apiRequest<DomainDnsCheckResponse>(
		`/api/v1/admin/domains/${encodeURIComponent(id)}/dns-check`,
		{
			method: 'POST'
		}
	);
}

export function rotateDomainDkim(id: string): Promise<DkimRotationResponse> {
	return apiRequest<DkimRotationResponse>(
		`/api/v1/admin/domains/${encodeURIComponent(id)}/dkim/rotate`,
		{
			method: 'POST'
		}
	);
}

export function createDomain(name: string): Promise<Domain> {
	return apiRequest<Domain>('/api/v1/admin/domains', {
		method: 'POST',
		body: { name }
	});
}

export function fetchMailboxes(): Promise<MailboxListResponse> {
	return apiRequest<MailboxListResponse>('/api/v1/admin/mailboxes');
}

export function createMailbox(input: CreateMailboxInput): Promise<Mailbox> {
	return apiRequest<Mailbox>('/api/v1/admin/mailboxes', {
		method: 'POST',
		body: input
	});
}

export type UpdateMailboxInput = {
	password?: string;
	quota_mb?: number;
	active?: boolean;
};

export function updateMailbox(id: string, input: UpdateMailboxInput): Promise<Mailbox> {
	return apiRequest<Mailbox>(`/api/v1/admin/mailboxes/${encodeURIComponent(id)}`, {
		method: 'PATCH',
		body: input
	});
}

export function deleteMailbox(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/admin/mailboxes/${encodeURIComponent(id)}`, {
		method: 'DELETE'
	});
}

export type CreateMailboxAliasInput = {
	name: string;
	domain_id: string;
	description?: string;
};

export function createMailboxAlias(id: string, input: CreateMailboxAliasInput): Promise<Mailbox> {
	return apiRequest<Mailbox>(`/api/v1/admin/mailboxes/${encodeURIComponent(id)}/aliases`, {
		method: 'POST',
		body: input
	});
}

export function deleteMailboxAlias(id: string, key: string): Promise<Mailbox> {
	return apiRequest<Mailbox>(
		`/api/v1/admin/mailboxes/${encodeURIComponent(id)}/aliases/${encodeURIComponent(key)}`,
		{ method: 'DELETE' }
	);
}

export function setDomainCatchAll(id: string, address: string | null): Promise<Domain> {
	return apiRequest<Domain>(`/api/v1/admin/domains/${encodeURIComponent(id)}/catch-all`, {
		method: 'PATCH',
		body: { address }
	});
}

export function fetchMailingLists(): Promise<MailingListListResponse> {
	return apiRequest<MailingListListResponse>('/api/v1/admin/mailing-lists');
}

export function createMailingList(input: CreateMailingListInput): Promise<MailingList> {
	return apiRequest<MailingList>('/api/v1/admin/mailing-lists', {
		method: 'POST',
		body: input
	});
}

export function updateMailingList(id: string, input: UpdateMailingListInput): Promise<MailingList> {
	return apiRequest<MailingList>(`/api/v1/admin/mailing-lists/${encodeURIComponent(id)}`, {
		method: 'PATCH',
		body: input
	});
}

export function deleteMailingList(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/admin/mailing-lists/${encodeURIComponent(id)}`, {
		method: 'DELETE'
	});
}

export function fetchDoctor(): Promise<DoctorReport> {
	return apiRequest<DoctorReport>('/api/v1/admin/doctor');
}

export function fetchSecurityPolicy(): Promise<SecurityPolicy> {
	return apiRequest<SecurityPolicy>('/api/v1/admin/security');
}

export function updateSecurityPolicy(
	input: Omit<SecurityPolicy, 'updated_at'>
): Promise<SecurityPolicy> {
	return apiRequest<SecurityPolicy>('/api/v1/admin/security', {
		method: 'PUT',
		body: input
	});
}

export function fetchAntiAbuse(): Promise<AntiAbuseSettings> {
	return apiRequest<AntiAbuseSettings>('/api/v1/admin/antiabuse');
}

export function updateAntiAbuse(input: UpdateAntiAbuseInput): Promise<AntiAbuseSettings> {
	return apiRequest<AntiAbuseSettings>('/api/v1/admin/antiabuse', {
		method: 'PUT',
		body: input
	});
}

export function fetchNotifications(): Promise<NotificationDashboard> {
	return apiRequest<NotificationDashboard>('/api/v1/admin/notifications');
}

export function updateNotificationSettings(
	input: UpdateNotificationsInput
): Promise<NotificationDashboard> {
	return apiRequest<NotificationDashboard>('/api/v1/admin/notifications', {
		method: 'PUT',
		body: input
	});
}

export function testNotifications(): Promise<NotificationTestResult> {
	return apiRequest<NotificationTestResult>('/api/v1/admin/notifications/test', {
		method: 'POST'
	});
}

export function fetchBackups(): Promise<BackupDashboard> {
	return apiRequest<BackupDashboard>('/api/v1/admin/backups');
}

export function updateBackupSettings(input: UpdateBackupInput): Promise<BackupDashboard> {
	return apiRequest<BackupDashboard>('/api/v1/admin/backups', {
		method: 'PUT',
		body: input
	});
}

export function testBackupConnection(input: BackupTestInput): Promise<BackupTestResult> {
	return apiRequest<BackupTestResult>('/api/v1/admin/backups/test', {
		method: 'POST',
		body: input
	});
}

export function runBackupNow(): Promise<BackupRun> {
	return apiRequest<BackupRun>('/api/v1/admin/backups/run', {
		method: 'POST'
	});
}

export function fetchUpdates(): Promise<UpdateDashboard> {
	return apiRequest<UpdateDashboard>('/api/v1/admin/updates');
}

export function updateUpdatePolicy(input: UpdatePolicyInput): Promise<UpdateDashboard> {
	return apiRequest<UpdateDashboard>('/api/v1/admin/updates', {
		method: 'PUT',
		body: input
	});
}

export function checkUpdates(): Promise<UpdateDashboard> {
	return apiRequest<UpdateDashboard>('/api/v1/admin/updates/check', {
		method: 'POST'
	});
}

export function applyUpdate(): Promise<UpdateDashboard> {
	return apiRequest<UpdateDashboard>('/api/v1/admin/updates/apply', {
		method: 'POST'
	});
}

export function dismissUpdateBanner(): Promise<UpdateDashboard> {
	return apiRequest<UpdateDashboard>('/api/v1/admin/updates/dismiss', {
		method: 'POST'
	});
}

export function fetchAntispam(): Promise<AntispamSettings> {
	return apiRequest<AntispamSettings>('/api/v1/admin/antispam');
}

export function updateAntispam(input: AntispamSettings): Promise<AntispamSettings> {
	return apiRequest<AntispamSettings>('/api/v1/admin/antispam', {
		method: 'PUT',
		body: input
	});
}

export function fetchOutbound(): Promise<OutboundSettings> {
	return apiRequest<OutboundSettings>('/api/v1/admin/outbound');
}

export function updateOutbound(input: UpdateOutboundInput): Promise<OutboundSettings> {
	return apiRequest<OutboundSettings>('/api/v1/admin/outbound', {
		method: 'PUT',
		body: input
	});
}

export function testOutbound(input: Omit<UpdateOutboundInput, 'mode'>): Promise<OutboundTestResult> {
	return apiRequest<OutboundTestResult>('/api/v1/admin/outbound/test', {
		method: 'POST',
		body: input
	});
}

export function fetchQueue(
	options: { search?: string; limit?: number; offset?: number } = {}
): Promise<QueuedMessagePage> {
	const params = new URLSearchParams();
	if (options.search) params.set('search', options.search);
	if (options.limit !== undefined) params.set('limit', String(options.limit));
	if (options.offset !== undefined) params.set('offset', String(options.offset));
	const query = params.toString();
	return apiRequest<QueuedMessagePage>(`/api/v1/admin/queue${query ? `?${query}` : ''}`);
}

export function fetchLogs(
	options: { search?: string; level?: string; limit?: number } = {}
): Promise<LogListResponse> {
	const params = new URLSearchParams();
	if (options.search) params.set('search', options.search);
	if (options.level) params.set('level', options.level);
	if (options.limit !== undefined) params.set('limit', String(options.limit));
	const query = params.toString();
	return apiRequest<LogListResponse>(`/api/v1/admin/logs${query ? `?${query}` : ''}`);
}

export function retryQueuedMessage(id: string): Promise<QueuedMessage> {
	return apiRequest<QueuedMessage>(`/api/v1/admin/queue/${encodeURIComponent(id)}/retry`, {
		method: 'POST'
	});
}

export function deleteQueuedMessage(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/admin/queue/${encodeURIComponent(id)}`, {
		method: 'DELETE'
	});
}

export type AuditLogQueryOptions = {
	limit?: number;
	offset?: number;
	search?: string;
	result?: string;
	actor_type?: string;
};

export function fetchAuditLogs(options: AuditLogQueryOptions = {}): Promise<AuditLogResponse> {
	const params = new URLSearchParams();
	if (options.limit !== undefined) params.set('limit', String(options.limit));
	if (options.offset !== undefined) params.set('offset', String(options.offset));
	if (options.search?.trim()) params.set('search', options.search.trim());
	if (options.result) params.set('result', options.result);
	if (options.actor_type) params.set('actor_type', options.actor_type);
	const query = params.toString();
	return apiRequest<AuditLogResponse>(`/api/v1/admin/audit-logs${query ? `?${query}` : ''}`);
}

export function fetchAuditSettings(): Promise<AuditSettings> {
	return apiRequest<AuditSettings>('/api/v1/admin/audit-settings');
}

export function updateAuditSettings(retentionDays: number): Promise<AuditSettings> {
	return apiRequest<AuditSettings>('/api/v1/admin/audit-settings', {
		method: 'PUT',
		body: { retention_days: retentionDays }
	});
}
