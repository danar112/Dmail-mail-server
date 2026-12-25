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

export function fetchAuditLogs(limit = 12, offset = 0): Promise<AuditLogResponse> {
	return apiRequest<AuditLogResponse>(
		`/api/v1/admin/audit-logs?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`
	);
}
