<script lang="ts">
	import { onMount } from 'svelte';
	import AuthShell from '../../../lib/components/AuthShell.svelte';
	import { ApiError, apiRequest } from '../../../lib/api';
	import { fetchSetupStatus, type SetupStatus } from '../../../lib/auth';

	let status = $state<SetupStatus | null>(null);
	let loadError = $state('');
	let name = $state('');
	let email = $state('');
	let password = $state('');
	let confirmPassword = $state('');
	let setupToken = $state('');
	let submitting = $state(false);
	let formError = $state('');
	let setupComplete = $state(false);

	onMount(() => {
		void loadStatus();
	});

	async function loadStatus() {
		status = null;
		loadError = '';
		try {
			status = await fetchSetupStatus();
		} catch (error) {
			loadError = messageFor(error);
		}
	}

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		formError = '';

		if (!name.trim()) {
			formError = 'Enter your name.';
			return;
		}
		if (password.length < 12) {
			formError = 'Password must be at least 12 characters.';
			return;
		}
		if (password !== confirmPassword) {
			formError = 'Passwords do not match.';
			return;
		}
		if (!setupToken.trim()) {
			formError = 'Enter the setup token from the server configuration.';
			return;
		}

		submitting = true;
		try {
			await apiRequest('/api/v1/setup', {
				method: 'POST',
				headers: { 'X-Dmail-Setup-Token': setupToken },
				body: { name, email, password }
			});
			password = '';
			confirmPassword = '';
			setupToken = '';
			setupComplete = true;
		} catch (error) {
			formError = messageFor(error);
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
	title="Set up Dmail"
	subtitle="Create the first administrator account. After this step, the setup endpoint closes permanently."
>
	{#if loadError}
		<div
			role="alert"
			class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
		>
			{loadError}
		</div>
		<button type="button" class="{primaryButtonClass} mt-4" onclick={() => void loadStatus()}>
			Try again
		</button>
	{:else if status === null}
		<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Checking setup status…</p>
	{:else if setupComplete}
		<div
			role="status"
			class="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm leading-6 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200"
		>
			Your administrator account has been created. Sign in and enroll two-factor authentication to
			finish securing the account.
		</div>
		<a href="/login" class="{primaryButtonClass} mt-5">Continue to sign in</a>
	{:else if !status.setup_required}
		<div
			role="status"
			class="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm leading-6 text-slate-700 dark:border-slate-700 dark:bg-slate-950/40 dark:text-slate-200"
		>
			Dmail is already set up. Sign in to continue.
		</div>
		<a href="/login" class="{primaryButtonClass} mt-5">Go to sign in</a>
	{:else if !status.setup_available}
		<div
			role="alert"
			class="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm leading-6 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
		>
			Setup is locked because this server has no setup token configured. Set
			<code class="font-mono text-xs">DMAIL_SETUP_TOKEN</code> to a random value of at least 16
			characters and restart Dmail, or ask your server administrator for the token.
		</div>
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
				<label for="name" class={labelClass}>Name</label>
				<input
					id="name"
					name="name"
					type="text"
					autocomplete="name"
					required
					maxlength="100"
					bind:value={name}
					class={inputClass}
					placeholder="Your name"
					disabled={submitting}
				/>
			</div>

			<div>
				<label for="email" class={labelClass}>Email</label>
				<input
					id="email"
					name="email"
					type="email"
					autocomplete="email"
					required
					maxlength="254"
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
					autocomplete="new-password"
					required
					minlength="12"
					maxlength="128"
					bind:value={password}
					class={inputClass}
					placeholder="At least 12 characters"
					disabled={submitting}
				/>
			</div>

			<div>
				<label for="confirm-password" class={labelClass}>Confirm password</label>
				<input
					id="confirm-password"
					name="confirm-password"
					type="password"
					autocomplete="new-password"
					required
					minlength="12"
					maxlength="128"
					bind:value={confirmPassword}
					class={inputClass}
					placeholder="Repeat the password"
					disabled={submitting}
				/>
			</div>

			<div>
				<label for="setup-token" class={labelClass}>Setup token</label>
				<input
					id="setup-token"
					name="setup-token"
					type="password"
					autocomplete="off"
					required
					bind:value={setupToken}
					class={inputClass}
					placeholder="Token from the server configuration"
					disabled={submitting}
				/>
				<p class="mt-1.5 text-xs leading-5 text-slate-500 dark:text-slate-400">
					The token is sent only to this server and is never stored by the browser after setup.
				</p>
			</div>

			<button type="submit" class="{primaryButtonClass} mt-2" disabled={submitting}>
				{submitting ? 'Creating administrator…' : 'Create administrator'}
			</button>
		</form>

		<p class="mt-5 text-center text-sm text-slate-600 dark:text-slate-300">
			Already set up?
			<a
				href="/login"
				class="font-semibold text-blue-700 underline-offset-4 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-300"
			>
				Sign in
			</a>
		</p>
	{/if}
</AuthShell>
