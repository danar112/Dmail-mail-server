<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import QRCode from 'qrcode';
	import AuthShell from '../../../../lib/components/AuthShell.svelte';
	import { ApiError, apiRequest } from '../../../../lib/api';
	import {
		fetchSession,
		logout,
		type AdminSummary,
		type TotpEnableResponse,
		type TotpSetupResponse
	} from '../../../../lib/auth';

	type Mode = 'loading' | 'setup' | 'verify' | 'recovery' | 'error';

	let mode = $state<Mode>('loading');
	let admin = $state<AdminSummary | null>(null);
	let setupData = $state<TotpSetupResponse | null>(null);
	let qrSvg = $state('');
	let code = $state('');
	let submitting = $state(false);
	let formError = $state('');
	let loadingError = $state('');
	let recoveryCodes = $state<string[]>([]);
	let recoverySaved = $state(false);
	let secretCopied = $state(false);
	let codesCopied = $state(false);

	const title = $derived(
		mode === 'setup'
			? 'Set up two-factor authentication'
			: mode === 'verify'
				? 'Verify your sign-in'
				: mode === 'recovery'
					? 'Save your recovery codes'
					: 'Two-factor authentication'
	);
	const subtitle = $derived(
		mode === 'setup'
			? 'Scan the QR code with your authenticator app, then enter the six-digit code it shows.'
			: mode === 'verify'
				? 'Enter the six-digit code from your authenticator app, or use one of your recovery codes.'
				: mode === 'recovery'
					? 'These codes are shown only once. Store them somewhere safe and offline.'
					: ''
	);

	onMount(() => {
		void initialise();
	});

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	async function initialise() {
		mode = 'loading';
		loadingError = '';
		formError = '';
		try {
			const session = await fetchSession();
			if (!session.authenticated) {
				await goto('/login', { replaceState: true });
				return;
			}
			if (session.verified) {
				await goto('/admin', { replaceState: true });
				return;
			}

			admin = session.admin;
			if (session.next === 'totp_setup') {
				await beginSetup();
			} else {
				mode = 'verify';
			}
		} catch (error) {
			loadingError = messageFor(error);
			mode = 'error';
		}
	}

	async function beginSetup() {
		submitting = true;
		formError = '';
		try {
			const data = await apiRequest<TotpSetupResponse>('/api/v1/auth/totp/setup', {
				method: 'POST'
			});
			setupData = data;
			mode = 'setup';
			try {
				qrSvg = await QRCode.toString(data.otpauth_uri, {
					type: 'svg',
					margin: 1,
					width: 220,
					errorCorrectionLevel: 'M',
					color: { dark: '#0f172a', light: '#ffffff' }
				});
			} catch {
				qrSvg = '';
			}
		} catch (error) {
			loadingError = messageFor(error);
			mode = 'error';
		} finally {
			submitting = false;
		}
	}

	async function handleEnable(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		submitting = true;
		try {
			const response = await apiRequest<TotpEnableResponse>('/api/v1/auth/totp/enable', {
				method: 'POST',
				body: { code: code.trim() }
			});
			recoveryCodes = response.recovery_codes;
			admin = response.admin;
			code = '';
			mode = 'recovery';
		} catch (error) {
			formError = messageFor(error);
			code = '';
		} finally {
			submitting = false;
		}
	}

	async function handleVerify(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		submitting = true;
		try {
			await apiRequest('/api/v1/auth/totp/verify', {
				method: 'POST',
				body: { code: code.trim() }
			});
			await goto('/admin', { replaceState: true });
		} catch (error) {
			formError = messageFor(error);
			code = '';
		} finally {
			submitting = false;
		}
	}

	async function useDifferentAccount() {
		try {
			await logout('current');
		} catch {
			// The session may already be expired; continue to the login page.
		}
		await goto('/login', { replaceState: true });
	}

	async function copyText(text: string, target: 'secret' | 'codes') {
		try {
			await navigator.clipboard.writeText(text);
			if (target === 'secret') secretCopied = true;
			if (target === 'codes') codesCopied = true;
		} catch {
			if (target === 'secret') secretCopied = false;
			if (target === 'codes') codesCopied = false;
		}
	}

	function continueToAdmin() {
		if (recoverySaved) void goto('/admin', { replaceState: true });
	}

	const inputClass =
		'mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500';
	const labelClass = 'block text-sm font-medium text-slate-700 dark:text-slate-200';
	const primaryButtonClass =
		'inline-flex w-full items-center justify-center rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-900';
	const secondaryButtonClass =
		'inline-flex w-full items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
</script>

<AuthShell {title} {subtitle}>
	{#if mode === 'loading'}
		<p class="text-sm text-slate-600 dark:text-slate-300" role="status">
			Checking your session and preparing authenticator setup…
		</p>
	{:else if mode === 'error'}
		<div
			role="alert"
			class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
		>
			{loadingError}
		</div>
		<button type="button" class="{primaryButtonClass} mt-4" onclick={() => void initialise()}>
			Try again
		</button>
		<button
			type="button"
			class="{secondaryButtonClass} mt-3"
			onclick={() => void useDifferentAccount()}
		>
			Use a different account
		</button>
	{:else if mode === 'setup' && setupData}
		<div class="space-y-5">
			{#if qrSvg}
				<div class="flex justify-center">
					<div
						class="w-fit rounded-2xl border border-slate-200 bg-white p-3 shadow-sm dark:border-slate-700"
						role="img"
						aria-label="QR code for setting up Dmail two-factor authentication"
					>
						{@html qrSvg}
					</div>
				</div>
			{/if}

			<div>
				<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
					Or enter this setup key manually
				</p>
				<div class="mt-2 flex items-center gap-2">
					<code
						class="min-w-0 flex-1 break-all rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 font-mono text-sm tracking-wide text-slate-900 select-all dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
						data-testid="totp-secret">{setupData.secret}</code
					>
					<button
						type="button"
						class="shrink-0 rounded-xl border border-slate-300 px-3 py-2.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
						onclick={() => void copyText(setupData?.secret ?? '', 'secret')}
					>
						{secretCopied ? 'Copied' : 'Copy'}
					</button>
				</div>
				<p class="mt-1.5 text-xs leading-5 text-slate-500 dark:text-slate-400">
					Account: {admin?.email ?? 'your administrator account'}
				</p>
			</div>

			<form class="space-y-4" onsubmit={handleEnable} novalidate>
				{#if formError}
					<div
						role="alert"
						class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
					>
						{formError}
					</div>
				{/if}
				<div>
					<label for="totp-code" class={labelClass}>Six-digit code</label>
					<input
						id="totp-code"
						name="totp-code"
						type="text"
						inputmode="numeric"
						autocomplete="one-time-code"
						pattern="[0-9]{6}"
						maxlength="6"
						required
						bind:value={code}
						class="{inputClass} text-center font-mono text-lg tracking-[0.35em]"
						placeholder="000000"
						disabled={submitting}
					/>
				</div>
				<button type="submit" class={primaryButtonClass} disabled={submitting}>
					{submitting ? 'Enabling…' : 'Enable two-factor authentication'}
				</button>
			</form>

			<button
				type="button"
				class="w-full rounded-lg px-3 py-2 text-center text-sm font-medium text-slate-600 transition hover:text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-slate-300 dark:hover:text-white"
				onclick={() => void useDifferentAccount()}
			>
				Use a different account
			</button>
		</div>
	{:else if mode === 'verify'}
		<form class="space-y-4" onsubmit={handleVerify} novalidate>
			{#if formError}
				<div
					role="alert"
					class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-relaxed text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{formError}
				</div>
			{/if}
			<div>
				<label for="verification-code" class={labelClass}>Verification code or recovery code</label>
				<input
					id="verification-code"
					name="verification-code"
					type="text"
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
				onclick={() => void useDifferentAccount()}
			>
				Use a different account
			</button>
		</form>
	{:else if mode === 'recovery'}
		<div class="space-y-5">
			<div
				role="alert"
				class="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
			>
				Two-factor authentication is now enabled. Save these recovery codes now; they will not be
				shown again. Each code can be used once if you lose access to your authenticator app.
			</div>

			<ul
				class="grid grid-cols-2 gap-2 rounded-2xl border border-slate-200 bg-slate-50 p-4 font-mono text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
				aria-label="Recovery codes"
			>
				{#each recoveryCodes as recoveryCode}
					<li class="rounded-lg bg-white px-2 py-1.5 text-center tracking-wide shadow-sm dark:bg-slate-900">
						{recoveryCode}
					</li>
				{/each}
			</ul>

			<button type="button" class="{secondaryButtonClass}" onclick={() => void copyText(recoveryCodes.join('\n'), 'codes')}>
				{codesCopied ? 'Copied to clipboard' : 'Copy all codes'}
			</button>

			<label class="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-200">
				<input
					type="checkbox"
					bind:checked={recoverySaved}
					class="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
				/>
				<span>I have stored these recovery codes in a safe place.</span>
			</label>

			<button
				type="button"
				class={primaryButtonClass}
				disabled={!recoverySaved}
				onclick={continueToAdmin}
			>
				Continue to admin
			</button>
		</div>
	{/if}
</AuthShell>
