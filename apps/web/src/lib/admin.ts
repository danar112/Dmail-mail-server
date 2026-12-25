import { apiRequest } from './api';

export type Overview = {
	version: string;
	build_commit: string;
	setup_completed: boolean;
	admin_count: number;
	active_admin_count: number;
	audit_event_count: number;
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

export function fetchAuditLogs(limit = 12, offset = 0): Promise<AuditLogResponse> {
	return apiRequest<AuditLogResponse>(
		`/api/v1/admin/audit-logs?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`
	);
}
