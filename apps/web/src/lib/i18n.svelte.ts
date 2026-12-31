import en from './i18n/en.json';
import id from './i18n/id.json';

export type Locale = 'en' | 'id';

const catalogs: Record<Locale, Record<string, string>> = { en, id };
const STORAGE_KEY = 'dmail.locale';
let currentLocale = $state<Locale>('en');
let initialised = false;

function isLocale(value: string | null | undefined): value is Locale {
	return value === 'en' || value === 'id';
}

export function getLocale(): Locale {
	return currentLocale;
}

export function initLocale(): Locale {
	if (typeof window === 'undefined' || initialised) return currentLocale;
	initialised = true;
	let stored: string | null = null;
	try {
		stored = window.localStorage.getItem(STORAGE_KEY);
	} catch {
		stored = null;
	}
	if (isLocale(stored)) {
		currentLocale = stored;
	} else if (window.navigator.language?.toLowerCase().startsWith('id')) {
		currentLocale = 'id';
	}
	document.documentElement.lang = currentLocale;
	return currentLocale;
}

export function setLocale(next: Locale): void {
	if (!isLocale(next)) return;
	currentLocale = next;
	if (typeof window === 'undefined') return;
	try {
		window.localStorage.setItem(STORAGE_KEY, next);
	} catch {
		// Storage may be unavailable (private mode); the in-memory locale still applies.
	}
	document.documentElement.lang = next;
}

export function localeTag(locale: Locale = currentLocale): string {
	return locale === 'id' ? 'id-ID' : 'en-US';
}

export function t(key: string, vars?: Record<string, string | number>): string {
	const template = catalogs[currentLocale][key] ?? key;
	if (!vars) return template;
	return template.replace(/\{(\w+)\}/g, (match, name: string) =>
		vars[name] !== undefined ? String(vars[name]) : match
	);
}

export function formatLocaleDate(
	value: string | null | undefined,
	options: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'short' },
	fallback = ''
): string {
	if (!value) return fallback;
	const date = new Date(value);
	if (Number.isNaN(date.getTime())) return value;
	return new Intl.DateTimeFormat(localeTag(), options).format(date);
}
