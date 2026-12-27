export type ApiErrorPayload = {
	code?: string;
	message?: string;
};

export class ApiError extends Error {
	readonly status: number;
	readonly code: string;

	constructor(message: string, status: number, code: string) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
	}
}

type ApiRequestOptions = {
	method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
	body?: unknown;
	csrf?: boolean;
	csrfCookie?: string;
	headers?: Record<string, string>;
};

function readCookie(name: string): string {
	if (typeof document === 'undefined') return '';

	const prefix = `${name}=`;
	for (const part of document.cookie.split(';')) {
		const trimmed = part.trim();
		if (trimmed.startsWith(prefix)) {
			try {
				return decodeURIComponent(trimmed.slice(prefix.length));
			} catch {
				return trimmed.slice(prefix.length);
			}
		}
	}
	return '';
}

export async function apiRequest<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
	const method = options.method ?? 'GET';
	const headers: Record<string, string> = {
		Accept: 'application/json',
		...(options.headers ?? {})
	};

	if (options.body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}

	const needsCsrf = options.csrf ?? !['GET', 'HEAD'].includes(method);
	if (needsCsrf) {
		const token = readCookie(options.csrfCookie ?? 'dmail_csrf');
		if (token) headers['X-CSRF-Token'] = token;
	}

	let response: Response;
	try {
		response = await fetch(path, {
			method,
			headers,
			body: options.body === undefined ? undefined : JSON.stringify(options.body),
			credentials: 'same-origin'
		});
	} catch {
		throw new ApiError(
			'Unable to reach the Dmail server. Check your connection and try again.',
			0,
			'network_error'
		);
	}

	const text = await response.text();
	let payload: unknown = null;
	if (text) {
		try {
			payload = JSON.parse(text);
		} catch {
			payload = null;
		}
	}

	if (!response.ok) {
		const error =
			typeof payload === 'object' && payload !== null ? (payload as ApiErrorPayload) : {};
		throw new ApiError(
			error.message || `Request failed with status ${response.status}.`,
			response.status,
			error.code || 'request_failed'
		);
	}

	return payload as T;
}
