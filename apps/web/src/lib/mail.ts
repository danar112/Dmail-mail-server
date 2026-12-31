import { apiRequest } from './api';

export type MailIdentity = {
	email: string;
};

export type MailNext = 'totp_verify' | null;

export type MailLoginResponse = {
	next: MailNext;
	user: MailIdentity;
};

export type MailSessionResponse = {
	authenticated: boolean;
	verified: boolean;
	next: MailNext;
	user: MailIdentity | null;
};

export type MailAccount = {
	email: string;
	display_name: string | null;
	used_disk_quota: number;
	max_disk_quota: number | null;
	totp_enabled: boolean;
	updated_at: string | null;
};

export type MailTotpSetupResponse = {
	secret: string;
	otpauth_uri: string;
};

export type MailTotpEnableResponse = {
	recovery_codes: string[];
};

export type MailAppPassword = {
	id: string;
	description: string;
	created_at: string | null;
	expires_at: string | null;
};

export type MailAppPasswordListResponse = {
	items: MailAppPassword[];
};

export type CreatedMailAppPassword = {
	id: string;
	description: string;
	secret: string;
	expires_at: string | null;
};

export type MessageResponse = {
	message: string;
};

export type MailTheme = 'system' | 'light' | 'dark';
export type MailDensity = 'comfortable' | 'compact';

export type MailPreferences = {
	theme: MailTheme;
	language: string;
	timezone: string | null;
	signature: string | null;
	density: MailDensity;
	keyboard_shortcuts: boolean;
	group_threads: boolean;
	updated_at: string | null;
};

export type UpdateMailPreferencesInput = {
	theme?: MailTheme;
	language?: string;
	timezone?: string;
	signature?: string;
	density?: MailDensity;
	keyboard_shortcuts?: boolean;
	group_threads?: boolean;
};

export type MailSenderListKind = 'allow' | 'deny';

export type MailSenderListEntry = {
	id: number;
	list: MailSenderListKind;
	entry: string;
	created_at: string | null;
};

export type MailSenderListResponse = {
	items: MailSenderListEntry[];
};

export type CreateMailSenderListEntryInput = {
	list: MailSenderListKind;
	entry: string;
};

export type MailFilterAction = 'move' | 'mark_read' | 'star' | 'delete' | 'label';

export type MailFilter = {
	id: number;
	name: string;
	enabled: boolean;
	from_contains: string | null;
	to_contains: string | null;
	subject_contains: string | null;
	body_contains: string | null;
	action: MailFilterAction;
	target_mailbox: string | null;
	target_label_id: number | null;
};

export type MailFilterListResponse = {
	items: MailFilter[];
	script_name: string;
};

export type CreateMailFilterInput = {
	name?: string;
	enabled?: boolean;
	from_contains?: string;
	to_contains?: string;
	subject_contains?: string;
	body_contains?: string;
	action: MailFilterAction;
	target_mailbox?: string;
	target_label_id?: number;
};

export type UpdateMailFilterInput = {
	name?: string;
	enabled?: boolean;
	from_contains?: string;
	to_contains?: string;
	subject_contains?: string;
	body_contains?: string;
	action?: MailFilterAction;
	target_mailbox?: string;
	target_label_id?: number;
};

export type MailVacationSettings = {
	enabled: boolean;
	subject: string | null;
	text_body: string | null;
};

export type UpdateMailVacationInput = {
	enabled: boolean;
	subject?: string;
	text_body?: string;
};

export type MailLabel = {
	id: number;
	name: string;
	keyword: string;
	created_at: string | null;
};

export type MailLabelListResponse = {
	items: MailLabel[];
};

export type CreateMailLabelInput = {
	name: string;
};

export const TIMEZONE_OPTIONS = [
	'',
	'UTC',
	'Asia/Jakarta',
	'Asia/Makassar',
	'Asia/Jayapura',
	'Asia/Singapore',
	'Asia/Tokyo',
	'Europe/London',
	'Europe/Berlin',
	'America/New_York',
	'America/Los_Angeles',
	'Australia/Sydney'
];

export function applyTheme(theme: MailTheme) {
	if (typeof document === 'undefined') return;
	try {
		localStorage.setItem('dmail-theme', theme);
	} catch {
		// Storage may be unavailable in private browsing; still apply for this page.
	}
	const dark =
		theme === 'dark' ||
		(theme === 'system' &&
			typeof window !== 'undefined' &&
			window.matchMedia('(prefers-color-scheme: dark)').matches);
	document.documentElement.classList.toggle('dark', dark);
}

export type MailFolder = {
	id: string;
	name: string;
	role: string | null;
	total_emails: number;
	unread_emails: number;
};

export type MailFolderListResponse = {
	items: MailFolder[];
};

export type MailAddress = {
	email: string;
	name?: string;
};

export type MailAttachment = {
	blob_id: string;
	name: string;
	content_type: string;
	size: number;
};

export type MailMessageSummary = {
	id: string;
	thread_id: string | null;
	subject: string;
	from: MailAddress[];
	to: MailAddress[];
	preview: string;
	received_at: string | null;
	sent_at: string | null;
	size: number;
	unread: boolean;
	flagged: boolean;
	is_draft: boolean;
	has_attachment: boolean;
	mailbox_ids: string[];
	label_keywords: string[];
	thread_count: number;
	thread_unread: number;
	thread_message_ids: string[];
};

export type MailMessageDetail = MailMessageSummary & {
	cc: MailAddress[];
	bcc: MailAddress[];
	reply_to: MailAddress[];
	text_body: string | null;
	html_body: string | null;
	attachments: MailAttachment[];
};

export type MailRecipientSuggestion = {
	email: string;
	name: string | null;
	last_used_at: string;
	use_count: number;
};

export type MailRecipientSuggestionListResponse = {
	items: MailRecipientSuggestion[];
};

export type MailMessageListResponse = {
	items: MailMessageSummary[];
	total: number;
	position: number;
	limit: number;
};

export type MailThreadResponse = {
	id: string;
	items: MailMessageSummary[];
};

export type MailAttachmentUpload = {
	name: string;
	content_type?: string;
	data_base64?: string;
	blob_id?: string;
};

export type SendMailMessageInput = {
	to: string;
	cc?: string;
	bcc?: string;
	subject?: string;
	text_body: string;
	html_body?: string;
	draft_id?: string;
	attachments?: MailAttachmentUpload[];
};

export type SaveMailDraftInput = {
	draft_id?: string;
	to: string;
	cc?: string;
	bcc?: string;
	subject?: string;
	text_body: string;
	html_body?: string;
	attachments?: MailAttachmentUpload[];
};

export type SaveMailDraftResponse = {
	id: string;
	saved_at: string;
	attachments: MailAttachment[];
};

export type UpdateMailMessageInput = {
	read?: boolean;
	flagged?: boolean;
	mailbox_id?: string;
};

export type BulkMailAction =
	| 'mark_read'
	| 'mark_unread'
	| 'star'
	| 'unstar'
	| 'move'
	| 'archive'
	| 'spam'
	| 'not_spam'
	| 'add_label'
	| 'remove_label'
	| 'delete';

export type BulkMailMessagesInput = {
	ids: string[];
	action: BulkMailAction;
	mailbox_id?: string;
	label_id?: number;
};

export type BulkMailMessagesResponse = {
	updated: number;
};

export type MailQuickFilter = 'all' | 'unread' | 'flagged' | 'attachments';

const MAIL_CSRF = { csrfCookie: 'dmail_mail_csrf' };

export function loginMailbox(email: string, password: string): Promise<MailLoginResponse> {
	return apiRequest<MailLoginResponse>('/api/v1/mail/auth/login', {
		method: 'POST',
		body: { email, password },
		csrf: false
	});
}

export function verifyMailboxTotp(code: string): Promise<MailLoginResponse> {
	return apiRequest<MailLoginResponse>('/api/v1/mail/auth/totp', {
		method: 'POST',
		body: { code },
		...MAIL_CSRF
	});
}

export function fetchMailSession(): Promise<MailSessionResponse> {
	return apiRequest<MailSessionResponse>('/api/v1/mail/auth/session');
}

export function logoutMailbox(): Promise<void> {
	return apiRequest<void>('/api/v1/mail/auth/logout', {
		method: 'POST',
		...MAIL_CSRF
	});
}

export function fetchMailAccount(): Promise<MailAccount> {
	return apiRequest<MailAccount>('/api/v1/mail/account');
}

export function updateMailAccount(displayName: string): Promise<MailAccount> {
	return apiRequest<MailAccount>('/api/v1/mail/account', {
		method: 'PATCH',
		body: { display_name: displayName },
		...MAIL_CSRF
	});
}

export function changeMailPassword(
	currentPassword: string,
	newPassword: string
): Promise<MessageResponse> {
	return apiRequest<MessageResponse>('/api/v1/mail/account/password', {
		method: 'POST',
		body: { current_password: currentPassword, new_password: newPassword },
		...MAIL_CSRF
	});
}

export function setupMailTotp(): Promise<MailTotpSetupResponse> {
	return apiRequest<MailTotpSetupResponse>('/api/v1/mail/totp/setup', {
		method: 'POST',
		...MAIL_CSRF
	});
}

export function enableMailTotp(code: string): Promise<MailTotpEnableResponse> {
	return apiRequest<MailTotpEnableResponse>('/api/v1/mail/totp/enable', {
		method: 'POST',
		body: { code },
		...MAIL_CSRF
	});
}

export function disableMailTotp(code: string): Promise<MessageResponse> {
	return apiRequest<MessageResponse>('/api/v1/mail/totp/disable', {
		method: 'POST',
		body: { code },
		...MAIL_CSRF
	});
}

export function fetchMailAppPasswords(): Promise<MailAppPasswordListResponse> {
	return apiRequest<MailAppPasswordListResponse>('/api/v1/mail/app-passwords');
}

export function createMailAppPassword(
	description: string,
	expiresInDays: number | null
): Promise<CreatedMailAppPassword> {
	return apiRequest<CreatedMailAppPassword>('/api/v1/mail/app-passwords', {
		method: 'POST',
		body: { description, expires_in_days: expiresInDays },
		...MAIL_CSRF
	});
}

export function deleteMailAppPassword(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/app-passwords/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function fetchMailPreferences(): Promise<MailPreferences> {
	return apiRequest<MailPreferences>('/api/v1/mail/preferences');
}

export function updateMailPreferences(
	input: UpdateMailPreferencesInput
): Promise<MailPreferences> {
	return apiRequest<MailPreferences>('/api/v1/mail/preferences', {
		method: 'PATCH',
		body: input,
		...MAIL_CSRF
	});
}

export function fetchMailFolders(): Promise<MailFolderListResponse> {
	return apiRequest<MailFolderListResponse>('/api/v1/mail/folders');
}

export function fetchMailFilters(): Promise<MailFilterListResponse> {
	return apiRequest<MailFilterListResponse>('/api/v1/mail/filters');
}

export function createMailFilter(input: CreateMailFilterInput): Promise<MailFilter> {
	return apiRequest<MailFilter>('/api/v1/mail/filters', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function updateMailFilter(id: number, input: UpdateMailFilterInput): Promise<MailFilter> {
	return apiRequest<MailFilter>(`/api/v1/mail/filters/${id}`, {
		method: 'PATCH',
		body: input,
		...MAIL_CSRF
	});
}

export function deleteMailFilter(id: number): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/filters/${id}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function fetchMailSenderLists(): Promise<MailSenderListResponse> {
	return apiRequest<MailSenderListResponse>('/api/v1/mail/sender-lists');
}

export function createMailSenderListEntry(
	input: CreateMailSenderListEntryInput
): Promise<MailSenderListEntry> {
	return apiRequest<MailSenderListEntry>('/api/v1/mail/sender-lists', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function deleteMailSenderListEntry(id: number): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/sender-lists/${id}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function fetchMailLabels(): Promise<MailLabelListResponse> {
	return apiRequest<MailLabelListResponse>('/api/v1/mail/labels');
}

export function createMailLabel(input: CreateMailLabelInput): Promise<MailLabel> {
	return apiRequest<MailLabel>('/api/v1/mail/labels', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function deleteMailLabel(id: number): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/labels/${id}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function fetchMailVacation(): Promise<MailVacationSettings> {
	return apiRequest<MailVacationSettings>('/api/v1/mail/vacation');
}

export function updateMailVacation(input: UpdateMailVacationInput): Promise<MailVacationSettings> {
	return apiRequest<MailVacationSettings>('/api/v1/mail/vacation', {
		method: 'PATCH',
		body: input,
		...MAIL_CSRF
	});
}

export function fetchMailMessages(options: {
	mailbox_id?: string;
	label_id?: number;
	search?: string;
	quick_filter?: MailQuickFilter;
	group_threads?: boolean;
	limit?: number;
	position?: number;
}): Promise<MailMessageListResponse> {
	const params = new URLSearchParams();
	if (options.mailbox_id) params.set('mailbox_id', options.mailbox_id);
	if (options.label_id !== undefined) params.set('label_id', String(options.label_id));
	if (options.search) params.set('search', options.search);
	if (options.quick_filter && options.quick_filter !== 'all') {
		params.set('quick_filter', options.quick_filter);
	}
	if (options.group_threads !== undefined) {
		params.set('group_threads', String(options.group_threads));
	}
	if (options.limit !== undefined) params.set('limit', String(options.limit));
	if (options.position !== undefined) params.set('position', String(options.position));
	const query = params.toString();
	return apiRequest<MailMessageListResponse>(`/api/v1/mail/messages${query ? `?${query}` : ''}`);
}

export function fetchRecipientSuggestions(
	query = '',
	limit = 10
): Promise<MailRecipientSuggestionListResponse> {
	const params = new URLSearchParams();
	if (query.trim()) params.set('q', query.trim());
	params.set('limit', String(limit));
	return apiRequest<MailRecipientSuggestionListResponse>(`/api/v1/mail/recipients?${params}`);
}

export function fetchMailMessage(id: string): Promise<MailMessageDetail> {
	return apiRequest<MailMessageDetail>(`/api/v1/mail/messages/${encodeURIComponent(id)}`);
}

export function fetchMailThread(threadId: string): Promise<MailThreadResponse> {
	return apiRequest<MailThreadResponse>(`/api/v1/mail/threads/${encodeURIComponent(threadId)}`);
}

export function sendMailMessage(input: SendMailMessageInput): Promise<MessageResponse> {
	return apiRequest<MessageResponse>('/api/v1/mail/messages', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function saveMailDraft(input: SaveMailDraftInput): Promise<SaveMailDraftResponse> {
	return apiRequest<SaveMailDraftResponse>('/api/v1/mail/drafts', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function deleteMailDraft(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/drafts/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function updateMailMessage(
	id: string,
	input: UpdateMailMessageInput
): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/messages/${encodeURIComponent(id)}`, {
		method: 'PATCH',
		body: input,
		...MAIL_CSRF
	});
}

export function deleteMailMessage(id: string): Promise<void> {
	return apiRequest<void>(`/api/v1/mail/messages/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		...MAIL_CSRF
	});
}

export function bulkMailMessages(input: BulkMailMessagesInput): Promise<BulkMailMessagesResponse> {
	return apiRequest<BulkMailMessagesResponse>('/api/v1/mail/messages/bulk', {
		method: 'POST',
		body: input,
		...MAIL_CSRF
	});
}

export function mailAttachmentUrl(attachment: MailAttachment): string {
	const params = new URLSearchParams();
	params.set('name', attachment.name);
	params.set('content_type', attachment.content_type);
	return `/api/v1/mail/attachments/${encodeURIComponent(attachment.blob_id)}?${params.toString()}`;
}
