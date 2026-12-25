<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import AuthShell from '../../../lib/components/AuthShell.svelte';
	import { ApiError, apiRequest } from '../../../lib/api';
	import {
		authenticatedLanding,
		fetchSession,
		fetchSetupStatus,
		type LoginResponse,
		type SetupStatus
	} from '../../../lib/auth';

	let email = $state('');
	let password = $state('');
	let submitting = $state(false);
	let formError = $state('');
	let setupStatus = $state<SetupStatus | null>(null);
	let checking = $state(true);

	onMount(() => {
		void initialise();
	});

	async function initialise() {
		checking = true;
		try {
			const session = await fetchSession();
			if (session.authenticated) {
				await goto(authenticatedLanding(session), { replaceState: true });
				return;
			}
			setupStatus = await fetchSetupStatus();
		} catch {
			setupStatus = null;
		} finally {
			checking = false;
		}
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		formError = '';
		submitting = true;
		try {
			await apiRequest<LoginResponse>('/api/v1/auth/login', {
				method: 'POST',
				body: { email, password }
			});
			password = '';
			await goto('/login/totp');
		} catch (error) {
			formError =
				error instanceof ApiError ? error.message : 'Something went wrong. Please try again.';
		} finally {
			submitting = false;
		}
	}

	const inputClass =
		'mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500';
	const labelClass = 'block text-sm font-medium text-slate-700 dark:text-slate-200';
	const primaryButtonClass =
		'inline-flex w-full items-center justify-center rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-900';
</script>

<AuthShell
	title="Sign in to Dmail"
	subtitle="Use your administrator account. Two-factor authentication is required."
>
	{#if checking}
		<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Checking server state…</p>
	{:else if setupStatus?.setup_required}
		{#if setupStatus.setup_available}
			<div
				role="status"
				class="rounded-xl border border-blue-200 bg-blue-50 px-4 py-3 text-sm leading-6 text-blue-900 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-200"
			>
				Dmail has not been set up yet. Create the first administrator account to get started.
			</div>
			<a href="/setup" class="{primaryButtonClass} mt-5">Start setup</a>
		{:else}
			<div
				role="alert"
				class="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
			>
				Dmail has not been set up yet, and setup is locked because this server has no setup token
				configured. Set <code class="font-mono text-xs">DMAIL_SETUP_TOKEN</code> and restart the
				server before continuing.
			</div>
		{/if}
	{:else}
		<form class="space-y-4" onsubmit={handleSubmit} novalidate>
			{#if formError}
				<div
					role="alert"
					class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{formError}
				</div>
			{/if}

			<div>
				<label for="email" class={labelClass}>Email</label>
				<input
					id="email"
					name="email"
					type="email"
					autocomplete="username"
					required
					bind:value={email}
					class={inputClass}
					placeholder="admin@example.com"
					disabled={submitting}
				/>
			</div>

			<div>
				<label for="password" class={labelClass}>Password</label>
				<input
					id="password"
					name="password"
					type="password"
					autocomplete="current-password"
					required
					bind:value={password}
					class={inputClass}
					placeholder="Your password"
					disabled={submitting}
				/>
			</div>

			<button type="submit" class="{primaryButtonClass} mt-2" disabled={submitting}>
				{submitting ? 'Signing in…' : 'Sign in'}
			</button>
		</form>
	{/if}
</AuthShell>
