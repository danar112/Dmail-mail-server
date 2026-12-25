import { apiRequest } from './api';

export type AdminSummary = {
	id: number;
	email: string;
	name: string;
	role: string;
};

export type AuthNext = 'totp_setup' | 'totp_verify' | null;

export type SessionResponse = {
	authenticated: boolean;
	verified: boolean;
	next: AuthNext;
	admin: AdminSummary | null;
};

export type SetupStatus = {
	setup_required: boolean;
	setup_available: boolean;
};

export type LoginResponse = {
	admin: AdminSummary;
	next: 'totp_setup' | 'totp_verify';
};

export type TotpSetupResponse = {
	secret: string;
	otpauth_uri: string;
};

export type TotpEnableResponse = {
	admin: AdminSummary;
	recovery_codes: string[];
};

export async function fetchSetupStatus(): Promise<SetupStatus> {
	return apiRequest<SetupStatus>('/api/v1/setup/status');
}

export async function fetchSession(): Promise<SessionResponse> {
	return apiRequest<SessionResponse>('/api/v1/auth/session');
}

export function authenticatedLanding(session: SessionResponse): '/login' | '/login/totp' | '/admin' {
	if (!session.authenticated) return '/login';
	if (!session.verified) return '/login/totp';
	return '/admin';
}

export async function logout(scope: 'current' | 'all' = 'current'): Promise<void> {
	await apiRequest<void>(scope === 'all' ? '/api/v1/auth/logout-all' : '/api/v1/auth/logout', {
		method: 'POST'
	});
}
