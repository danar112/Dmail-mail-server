<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import AuthShell from '../../../lib/components/AuthShell.svelte';
	import { ApiError } from '../../../lib/api';
	import {
		fetchMailSession,
		loginMailbox,
		logoutMailbox,
		verifyMailboxTotp
	} from '../../../lib/mail';

	let step = $state<'loading' | 'login' | 'totp'>('loading');
	let email = $state('');
	let password = $state('');
	let code = $state('');
	let submitting = $state(false);
	let formError = $state('');
	let infoMessage = $state('');

	onMount(() => {
		void initialise();
	});

	async function initialise() {
		try {
			if (new URLSearchParams(window.location.search).has('changed')) {
				infoMessage = 'Password changed. Sign in again with your new password.';
			}
			const session = await fetchMailSession();
			if (!session.authenticated) {
				step = 'login';
				return;
			}
			if (session.verified) {
				await goto('/account', { replaceState: true });
				return;
			}
			email = session.user?.email ?? '';
			step = 'totp';
		} catch {
			step = 'login';
		}
	}

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	async function handleLogin(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		infoMessage = '';
		if (!email.trim() || !password) {
			formError = 'Enter your mailbox email and password.';
			return;
		}
		submitting = true;
		try {
			const response = await loginMailbox(email, password);
			password = '';
			if (response.next === 'totp_verify') {
				email = response.user.email;
				step = 'totp';
				return;
			}
			await goto('/account');
		} catch (error) {
			formError = messageFor(error);
		} finally {
			submitting = false;
		}
	}

	async function handleTotp(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		if (!code.trim()) {
			formError = 'Enter your verification code or a recovery code.';
			return;
		}
		submitting = true;
		try {
			await verifyMailboxTotp(code.trim());
			code = '';
			await goto('/account');
		} catch (error) {
			formError = messageFor(error);
			code = '';
		} finally {
			submitting = false;
		}
	}

	async function useDifferentAccount() {
		try {
			await logoutMailbox();
		} catch {
			// The partial session may already be expired; continue to the sign-in form.
		}
		code = '';
		formError = '';
		step = 'login';
	}

	const inputClass =
		'mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500';
	const labelClass = 'block text-sm font-medium text-slate-700 dark:text-slate-200';
	const primaryButtonClass =
		'inline-flex w-full items-center justify-center rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-900';
	const secondaryButtonClass =
		'inline-flex w-full items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
</script>

<AuthShell
	title={step === 'totp' ? 'Verify your mailbox sign-in' : 'Sign in to your mailbox'}
	subtitle={step === 'totp'
		? 'Enter the six-digit code from your authenticator app, or use one of your recovery codes.'
		: 'Use your mailbox email address and password to manage your account and app passwords.'}
>
	{#if step === 'loading'}
		<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Checking your session…</p>
	{:else if step === 'login'}
		<form class="space-y-4" onsubmit={handleLogin} novalidate>
			{#if infoMessage}
				<div
					role="status"
					class="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm leading-6 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
				>
					{infoMessage}
				</div>
			{/if}
			{#if formError}
				<div
					role="alert"
					class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{formError}
				</div>
			{/if}
			<div>
				<label for="mail-email" class={labelClass}>Email</label>
				<input
					id="mail-email"
					name="email"
					type="email"
					autocomplete="username"
					autocapitalize="none"
					spellcheck="false"
					required
					bind:value={email}
					class={inputClass}
					placeholder="alice@example.com"
					disabled={submitting}
				/>
			</div>
			<div>
				<label for="mail-password" class={labelClass}>Password</label>
				<input
					id="mail-password"
					name="password"
					type="password"
					autocomplete="current-password"
					required
					bind:value={password}
					class={inputClass}
					disabled={submitting}
				/>
			</div>
			<button type="submit" class={primaryButtonClass} disabled={submitting}>
				{submitting ? 'Signing in…' : 'Sign in'}
			</button>
		</form>
	{:else}
		<form class="space-y-4" onsubmit={handleTotp} novalidate>
			{#if formError}
				<div
					role="alert"
					class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{formError}
				</div>
			{/if}
			<div>
				<label for="mail-totp-code" class={labelClass}>Verification code or recovery code</label>
				<input
					id="mail-totp-code"
					name="code"
					type="text"
					inputmode="text"
					autocomplete="one-time-code"
					autocapitalize="none"
					spellcheck="false"
					required
					bind:value={code}
					class="{inputClass} font-mono"
					placeholder="123456 or xxxx-xxxx-xxxx-xxxx"
					disabled={submitting}
				/>
			</div>
			<button type="submit" class={primaryButtonClass} disabled={submitting}>
				{submitting ? 'Verifying…' : 'Verify and continue'}
			</button>
			<button
				type="button"
				class="w-full rounded-lg px-3 py-2 text-center text-sm font-medium text-slate-600 transition hover:text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-slate-300 dark:hover:text-white"
				disabled={submitting}
				onclick={() => void useDifferentAccount()}
			>
				Use a different account
			</button>
		</form>
	{/if}
	<p class="mt-5 text-center text-xs text-slate-500 dark:text-slate-400">
		<a
			href="/login"
			class="rounded hover:text-slate-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:text-slate-200"
		>
			Administrator sign in
		</a>
	</p>
</AuthShell>
