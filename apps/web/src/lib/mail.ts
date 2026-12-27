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
