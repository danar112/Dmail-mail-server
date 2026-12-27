<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import { ApiError } from '../../lib/api';
	import {
		applyTheme,
		deleteMailMessage,
		fetchMailFolders,
		fetchMailMessage,
		fetchMailMessages,
		fetchMailPreferences,
		fetchMailSession,
		mailAttachmentUrl,
		logoutMailbox,
		sendMailMessage,
		updateMailMessage,
		type MailFolder,
		type MailMessageDetail,
		type MailMessageSummary,
		type MailPreferences
	} from '../../lib/mail';

	const PAGE_SIZE = 25;
	const MAX_ATTACHMENTS = 10;
	const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
	const MAX_ATTACHMENTS_TOTAL_BYTES = 10 * 1024 * 1024;

	let loading = $state(true);
	let loadError = $state('');
	let userEmail = $state('');

	let folders = $state<MailFolder[]>([]);
	let foldersError = $state('');
	let selectedFolderId = $state('');

	let messages = $state<MailMessageSummary[]>([]);
	let total = $state(0);
	let position = $state(0);
	let listLoading = $state(false);
	let listError = $state('');
	let searchInput = $state('');
	let search = $state('');

	let selectedMessageId = $state<string | null>(null);
	let detail = $state<MailMessageDetail | null>(null);
	let detailLoading = $state(false);
	let detailError = $state('');
	let allowRemoteImages = $state(false);
	let actionError = $state('');
	let actionSuccess = $state('');
	let actionBusy = $state(false);
	let moveTarget = $state('');
	let confirmDelete = $state(false);

	let composeOpen = $state(false);
	let composeTo = $state('');
	let composeCc = $state('');
	let composeBcc = $state('');
	let composeSubject = $state('');
	let composeBody = $state('');
	let sending = $state(false);
	let composeError = $state('');
	let attachments = $state<
		{ name: string; content_type: string; size: number; data_base64: string }[]
	>([]);
	let attachmentError = $state('');
	let fileInput = $state<HTMLInputElement | null>(null);
	let preferences = $state<MailPreferences | null>(null);

	const selectedFolder = $derived(folders.find((folder) => folder.id === selectedFolderId));
	const selectedFolderRole = $derived(selectedFolder?.role ?? null);
	const htmlSrcDoc = $derived.by(() => {
		if (!detail?.html_body) return '';
		const csp = allowRemoteImages
			? "default-src 'none'; img-src data: https: http:; style-src 'unsafe-inline'; font-src data:;"
			: "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:;";
		return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>body{margin:0;padding:4px;font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.55;color:#0f172a;word-break:break-word;background:transparent}img{max-width:100%;height:auto}a{color:#1d4ed8}@media (prefers-color-scheme: dark){body{color:#e2e8f0}a{color:#93c5fd}}</style></head><body>${detail.html_body}</body></html>`;
	});

	onMount(() => {
		void initialise();
	});

	function messageFor(error: unknown): string {
		if (error instanceof ApiError) return error.message;
		return 'Something went wrong. Please try again.';
	}

	async function handleAuthError(error: unknown): Promise<boolean> {
		if (error instanceof ApiError && error.status === 401) {
			await goto('/account/login', { replaceState: true });
			return true;
		}
		return false;
	}

	async function initialise() {
		loading = true;
		loadError = '';
		try {
			const session = await fetchMailSession();
			if (!session.authenticated || !session.verified) {
				await goto('/account/login', { replaceState: true });
				return;
			}
			userEmail = session.user?.email ?? '';
			try {
				preferences = await fetchMailPreferences();
				applyTheme(preferences.theme);
			} catch {
				preferences = null;
			}
			await loadFolders(true);
		} catch (error) {
			if (await handleAuthError(error)) return;
			loadError = messageFor(error);
		} finally {
			loading = false;
		}
	}

	async function loadFolders(selectInitial = false) {
		try {
			const result = await fetchMailFolders();
			folders = result.items;
			foldersError = '';
			if (
				!selectedFolderId ||
				!folders.some((folder) => folder.id === selectedFolderId)
			) {
				const inbox = folders.find((folder) => folder.role === 'inbox') ?? folders[0];
				selectedFolderId = inbox?.id ?? '';
			}
			if (!moveTarget || !folders.some((folder) => folder.id === moveTarget)) {
				moveTarget = folders.find((folder) => folder.id !== selectedFolderId)?.id ?? '';
			}
			if (selectInitial || selectedFolderId) {
				await loadMessages();
			}
		} catch (error) {
			if (await handleAuthError(error)) return;
			foldersError = messageFor(error);
		}
	}

	async function loadMessages() {
		if (!selectedFolderId) {
			messages = [];
			total = 0;
			return;
		}
		listLoading = true;
		listError = '';
		try {
			const result = await fetchMailMessages({
				mailbox_id: selectedFolderId,
				search: search.trim() || undefined,
				limit: PAGE_SIZE,
				position
			});
			messages = result.items;
			total = result.total;
			if (
				selectedMessageId &&
				!result.items.some((message) => message.id === selectedMessageId)
			) {
				selectedMessageId = null;
				detail = null;
			}
		} catch (error) {
			if (await handleAuthError(error)) return;
			listError = messageFor(error);
		} finally {
			listLoading = false;
		}
	}

	async function refreshAll() {
		await loadFolders(false);
	}

	async function selectFolder(folder: MailFolder) {
		if (selectedFolderId === folder.id) return;
		selectedFolderId = folder.id;
		position = 0;
		selectedMessageId = null;
		detail = null;
		actionError = '';
		actionSuccess = '';
		detailError = '';
		confirmDelete = false;
		const nextTarget = folders.find((item) => item.id !== folder.id);
		moveTarget = nextTarget?.id ?? '';
		await loadMessages();
	}

	async function handleSearch(event: SubmitEvent) {
		event.preventDefault();
		search = searchInput.trim();
		position = 0;
		selectedMessageId = null;
		detail = null;
		detailError = '';
		await loadMessages();
	}

	async function clearSearch() {
		searchInput = '';
		search = '';
		position = 0;
		await loadMessages();
	}

	async function changePage(nextPosition: number) {
		if (nextPosition < 0) return;
		position = nextPosition;
		selectedMessageId = null;
		detail = null;
		await loadMessages();
	}

	async function openMessage(message: MailMessageSummary) {
		selectedMessageId = message.id;
		detailLoading = true;
		detailError = '';
		actionError = '';
		actionSuccess = '';
		confirmDelete = false;
		allowRemoteImages = false;
		try {
			const loaded = await fetchMailMessage(message.id);
			detail = loaded;
			if (message.unread) {
				try {
					await updateMailMessage(message.id, { read: true });
					detail = { ...loaded, unread: false };
					messages = messages.map((item) =>
						item.id === message.id ? { ...item, unread: false } : item
					);
					folders = folders.map((folder) =>
						folder.id === selectedFolderId && folder.unread_emails > 0
							? { ...folder, unread_emails: folder.unread_emails - 1 }
							: folder
					);
				} catch (error) {
					if (await handleAuthError(error)) return;
				}
			}
		} catch (error) {
			if (await handleAuthError(error)) return;
			detail = null;
			detailError = messageFor(error);
		} finally {
			detailLoading = false;
		}
	}

	function closeDetail() {
		selectedMessageId = null;
		detail = null;
		detailError = '';
		confirmDelete = false;
	}

	async function toggleRead() {
		if (!detail) return;
		actionBusy = true;
		actionError = '';
		actionSuccess = '';
		const nextRead = detail.unread;
		try {
			await updateMailMessage(detail.id, { read: nextRead });
			detail = { ...detail, unread: !nextRead };
			messages = messages.map((item) =>
				item.id === detail?.id ? { ...item, unread: !nextRead } : item
			);
			actionSuccess = nextRead ? 'Marked as read.' : 'Marked as unread.';
			await loadFolders();
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			actionBusy = false;
		}
	}

	async function toggleFlag() {
		if (!detail) return;
		actionBusy = true;
		actionError = '';
		actionSuccess = '';
		const nextFlagged = !detail.flagged;
		try {
			await updateMailMessage(detail.id, { flagged: nextFlagged });
			detail = { ...detail, flagged: nextFlagged };
			messages = messages.map((item) =>
				item.id === detail?.id ? { ...item, flagged: nextFlagged } : item
			);
			actionSuccess = nextFlagged ? 'Starred.' : 'Star removed.';
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			actionBusy = false;
		}
	}

	async function handleMove() {
		if (!detail || !moveTarget) return;
		actionBusy = true;
		actionError = '';
		actionSuccess = '';
		try {
			await updateMailMessage(detail.id, { mailbox_id: moveTarget });
			const folder = folders.find((item) => item.id === moveTarget);
			actionSuccess = `Moved to ${folder?.name ?? 'folder'}.`;
			closeDetail();
			await loadFolders();
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			actionBusy = false;
		}
	}

	async function handleDelete() {
		if (!detail) return;
		if (!confirmDelete) {
			confirmDelete = true;
			return;
		}
		actionBusy = true;
		actionError = '';
		actionSuccess = '';
		const permanent = selectedFolderRole === 'trash';
		try {
			await deleteMailMessage(detail.id);
			actionSuccess = permanent ? 'Message deleted permanently.' : 'Message moved to Trash.';
			closeDetail();
			await loadFolders();
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			actionBusy = false;
		}
	}

	function withSignature(body: string): string {
		const signature = preferences?.signature?.trim();
		if (!signature) return body;
		const trimmed = body.replace(/\s+$/, '');
		return trimmed ? `${trimmed}\n\n-- \n${signature}` : `\n\n-- \n${signature}`;
	}

	function openCompose(prefill?: { to?: string; subject?: string; body?: string }) {
		composeOpen = true;
		composeError = '';
		attachmentError = '';
		actionError = '';
		actionSuccess = '';
		composeTo = prefill?.to ?? '';
		composeSubject = prefill?.subject ?? '';
		composeBody = withSignature(prefill?.body ?? '');
		if (!prefill) {
			composeCc = '';
			composeBcc = '';
			attachments = [];
			if (fileInput) fileInput.value = '';
		}
	}

	function closeCompose() {
		composeOpen = false;
		composeError = '';
		attachmentError = '';
	}

	function arrayBufferToBase64(buffer: ArrayBuffer): string {
		const bytes = new Uint8Array(buffer);
		let binary = '';
		const chunk = 0x8000;
		for (let index = 0; index < bytes.length; index += chunk) {
			binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
		}
		return btoa(binary);
	}

	async function handleFilesSelected(event: Event) {
		attachmentError = '';
		const input = event.currentTarget as HTMLInputElement;
		const files = Array.from(input.files ?? []);
		if (files.length === 0) return;
		if (attachments.length + files.length > MAX_ATTACHMENTS) {
			attachmentError = `A message can have at most ${MAX_ATTACHMENTS} attachments.`;
			input.value = '';
			return;
		}
		let total = attachments.reduce((sum, item) => sum + item.size, 0);
		const next: typeof attachments = [];
		for (const file of files) {
			if (file.size > MAX_ATTACHMENT_BYTES) {
				attachmentError = `Attachment ${file.name} is larger than 10 MB.`;
				input.value = '';
				return;
			}
			if (total + file.size > MAX_ATTACHMENTS_TOTAL_BYTES) {
				attachmentError = 'Attachments total more than 10 MB.';
				input.value = '';
				return;
			}
			total += file.size;
			try {
				const data = arrayBufferToBase64(await file.arrayBuffer());
				next.push({
					name: file.name,
					content_type: file.type || 'application/octet-stream',
					size: file.size,
					data_base64: data
				});
			} catch {
				attachmentError = `Could not read ${file.name}.`;
				input.value = '';
				return;
			}
		}
		attachments = [...attachments, ...next];
		input.value = '';
	}

	function removeAttachment(index: number) {
		attachments = attachments.filter((_, itemIndex) => itemIndex !== index);
		attachmentError = '';
	}

	function replyToMessage() {
		if (!detail) return;
		const from = detail.from[0];
		const to = from ? (from.name ? `${from.name} <${from.email}>` : from.email) : '';
		const subject = detail.subject.toLowerCase().startsWith('re:')
			? detail.subject
			: `Re: ${detail.subject}`;
		const quoted = (detail.text_body ?? detail.preview)
			.split('\n')
			.map((line) => `> ${line}`)
			.join('\n');
		openCompose({
			to,
			subject,
			body: `\n\nOn ${formatDate(detail.received_at ?? detail.sent_at)}\n${quoted}`
		});
	}

	async function handleSend(event: SubmitEvent) {
		event.preventDefault();
		composeError = '';
		if (!composeTo.trim()) {
			composeError = 'Add at least one recipient.';
			return;
		}
		if (!composeBody.trim()) {
			composeError = 'Write a message body.';
			return;
		}
		sending = true;
		try {
			const result = await sendMailMessage({
				to: composeTo,
				cc: composeCc,
				bcc: composeBcc,
				subject: composeSubject,
				text_body: composeBody,
				attachments: attachments.map(({ name, content_type, data_base64 }) => ({
					name,
					content_type,
					data_base64
				}))
			});
			composeOpen = false;
			composeTo = '';
			composeCc = '';
			composeBcc = '';
			composeSubject = '';
			composeBody = '';
			attachments = [];
			attachmentError = '';
			if (fileInput) fileInput.value = '';
			actionSuccess = result.message;
			await loadFolders();
		} catch (error) {
			if (await handleAuthError(error)) return;
			composeError = messageFor(error);
		} finally {
			sending = false;
		}
	}

	async function handleLogout() {
		try {
			await logoutMailbox();
		} catch {
			// Session may already be expired.
		}
		await goto('/account/login', { replaceState: true });
	}

	function senderLabel(message: Pick<MailMessageSummary, 'from'>): string {
		const first = message.from[0];
		if (!first) return 'Unknown sender';
		return first.name || first.email;
	}

	function addressLabel(address: { name?: string; email: string }): string {
		return address.name ? `${address.name} <${address.email}>` : address.email;
	}

	function formatDate(value: string | null): string {
		if (!value) return '';
		const date = new Date(value);
		if (Number.isNaN(date.getTime())) return value;
		const options: Intl.DateTimeFormatOptions = {
			dateStyle: 'medium',
			timeStyle: 'short'
		};
		if (preferences?.timezone) options.timeZone = preferences.timezone;
		try {
			return new Intl.DateTimeFormat(undefined, options).format(date);
		} catch {
			return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(
				date
			);
		}
	}

	function formatShortDate(value: string | null): string {
		if (!value) return '';
		const date = new Date(value);
		if (Number.isNaN(date.getTime())) return value;
		const now = new Date();
		try {
			const timeZone = preferences?.timezone || undefined;
			if (date.toDateString() === now.toDateString()) {
				return new Intl.DateTimeFormat(undefined, {
					hour: '2-digit',
					minute: '2-digit',
					timeZone
				}).format(date);
			}
			return new Intl.DateTimeFormat(undefined, {
				month: 'short',
				day: 'numeric',
				timeZone
			}).format(date);
		} catch {
			return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(date);
		}
	}

	function formatBytes(bytes: number): string {
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
		return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
	}

	const inputClass =
		'mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500';
	const labelClass = 'block text-sm font-medium text-slate-700 dark:text-slate-200';
	const primaryButtonClass =
		'inline-flex items-center justify-center rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 dark:focus-visible:ring-offset-slate-900';
	const secondaryButtonClass =
		'inline-flex items-center justify-center rounded-xl border border-slate-300 px-3 py-2 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
	const smallButtonClass =
		'inline-flex items-center justify-center rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
	const cardClass =
		'rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/60';
	const alertErrorClass =
		'rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm leading-6 text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200';
	const alertSuccessClass =
		'rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm leading-6 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200';
</script>

<svelte:head>
	<title>Mail — Dmail</title>
</svelte:head>

<div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
	<header class="border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70">
		<div class="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
			<div class="flex items-center gap-3">
				<a
					href="/mail"
					class="flex items-center gap-2.5 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
				>
					<img src={dmailMark} alt="" class="h-9 w-9" width="36" height="36" />
					<span class="text-lg font-bold tracking-tight">Dmail</span>
					<span class="rounded-full bg-blue-600/10 px-2.5 py-1 text-xs font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200">
						Mail
					</span>
				</a>
			</div>
			<div class="flex items-center gap-2 sm:gap-3">
				<a href="/account" class="hidden text-sm text-slate-600 hover:text-slate-900 sm:inline dark:text-slate-300 dark:hover:text-white">
					Account
				</a>
				<span class="hidden text-sm text-slate-600 lg:inline dark:text-slate-300">{userEmail}</span>
				<button type="button" class="{secondaryButtonClass} px-3 py-1.5 text-xs" onclick={() => void handleLogout()}>
					Sign out
				</button>
			</div>
		</div>
	</header>

	<main class="mx-auto max-w-7xl px-4 py-6 sm:px-6">
		{#if loading}
			<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Loading your mailbox…</p>
		{:else if loadError}
			<div role="alert" class={alertErrorClass}>{loadError}</div>
			<button type="button" class="{secondaryButtonClass} mt-4" onclick={() => void initialise()}>
				Try again
			</button>
		{:else}
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div>
					<h1 class="text-2xl font-bold tracking-tight text-slate-950 dark:text-white">Mail</h1>
					<p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
						{selectedFolder?.name ?? 'Mailbox'} · {total} message{total === 1 ? '' : 's'}
					</p>
				</div>
				<button type="button" class={primaryButtonClass} onclick={() => openCompose()}>
					Compose
				</button>
			</div>

			{#if actionError}
				<div role="alert" class="{alertErrorClass} mt-4">{actionError}</div>
			{/if}
			{#if actionSuccess}
				<div role="status" class="{alertSuccessClass} mt-4">{actionSuccess}</div>
			{/if}

			{#if composeOpen}
				<section class="{cardClass} mt-4" aria-label="Compose message">
					<div class="flex items-center justify-between gap-3">
						<h2 class="text-base font-semibold text-slate-950 dark:text-white">New message</h2>
						<button type="button" class="{smallButtonClass}" disabled={sending} onclick={closeCompose}>
							Close
						</button>
					</div>
					<form class="mt-4 grid gap-3 md:grid-cols-2" onsubmit={handleSend} novalidate>
						{#if composeError}
							<div role="alert" class="{alertErrorClass} md:col-span-2">{composeError}</div>
						{/if}
						<div>
							<label for="compose-to" class={labelClass}>To</label>
							<input
								id="compose-to"
								type="text"
								autocomplete="off"
								placeholder="alice@example.com, Bob <bob@example.net>"
								bind:value={composeTo}
								class={inputClass}
								disabled={sending}
							/>
						</div>
						<div>
							<label for="compose-subject" class={labelClass}>Subject</label>
							<input
								id="compose-subject"
								type="text"
								autocomplete="off"
								maxlength="500"
								bind:value={composeSubject}
								class={inputClass}
								disabled={sending}
							/>
						</div>
						<div>
							<label for="compose-cc" class={labelClass}>Cc (optional)</label>
							<input
								id="compose-cc"
								type="text"
								autocomplete="off"
								bind:value={composeCc}
								class={inputClass}
								disabled={sending}
							/>
						</div>
						<div>
							<label for="compose-bcc" class={labelClass}>Bcc (optional)</label>
							<input
								id="compose-bcc"
								type="text"
								autocomplete="off"
								bind:value={composeBcc}
								class={inputClass}
								disabled={sending}
							/>
						</div>
						<div class="md:col-span-2">
							<label for="compose-body" class={labelClass}>Message</label>
							<textarea
								id="compose-body"
								rows="8"
								bind:value={composeBody}
								class={inputClass}
								disabled={sending}
							></textarea>
						</div>
						<div class="md:col-span-2">
							{#if attachmentError}
								<div role="alert" class="{alertErrorClass} mb-3">{attachmentError}</div>
							{/if}
							<label for="compose-attachments" class={labelClass}>
								Attachments (optional, up to 10 files / 10 MB total)
							</label>
							<input
								id="compose-attachments"
								bind:this={fileInput}
								type="file"
								multiple
								onchange={handleFilesSelected}
								class="mt-1.5 block w-full cursor-pointer rounded-xl border border-slate-300 bg-white text-sm text-slate-700 file:mr-3 file:border-0 file:bg-slate-100 file:px-3 file:py-2.5 file:text-sm file:font-semibold file:text-slate-800 hover:file:bg-slate-200 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-200 dark:file:bg-slate-800 dark:file:text-slate-100"
								disabled={sending}
							/>
							{#if attachments.length > 0}
								<ul class="mt-2 flex flex-wrap gap-2">
									{#each attachments as attachment, index (attachment.name + index)}
										<li class="inline-flex items-center gap-2 rounded-full bg-slate-100 px-3 py-1 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-200">
											<span class="max-w-[220px] truncate">{attachment.name}</span>
											<span class="text-slate-500 dark:text-slate-400">{formatBytes(attachment.size)}</span>
											<button
												type="button"
												class="rounded-full px-1 font-bold text-red-700 hover:bg-red-100 disabled:opacity-60 dark:text-red-300 dark:hover:bg-red-950/40"
												aria-label={`Remove ${attachment.name}`}
												disabled={sending}
												onclick={() => removeAttachment(index)}
											>
												×
											</button>
										</li>
									{/each}
								</ul>
							{/if}
							<p class="mt-1 text-xs text-amber-700 dark:text-amber-300">
								Attachments are not scanned for malware.
							</p>
						</div>
						<div class="flex flex-wrap gap-2 md:col-span-2">
							<button type="submit" class={primaryButtonClass} disabled={sending}>
								{sending ? 'Sending…' : 'Send message'}
							</button>
							<button type="button" class={secondaryButtonClass} disabled={sending} onclick={closeCompose}>
								Cancel
							</button>
							<span class="self-center text-xs text-slate-500 dark:text-slate-400">
								Plain-text message with optional file attachments.
							</span>
						</div>
					</form>
				</section>
			{/if}

			{#if foldersError}
				<div role="alert" class="{alertErrorClass} mt-4">{foldersError}</div>
			{/if}

			<div class="mt-4 grid gap-4 lg:grid-cols-[180px_minmax(240px,320px)_minmax(0,1fr)]">
				<nav class={cardClass} aria-label="Mail folders">
					<h2 class="hidden text-xs font-semibold uppercase tracking-wide text-slate-500 lg:block dark:text-slate-400">
						Folders
					</h2>
					<div class="flex gap-2 overflow-x-auto pb-1 lg:mt-3 lg:flex-col lg:overflow-visible lg:pb-0">
						{#each folders as folder (folder.id)}
							<button
								type="button"
								class={folder.id === selectedFolderId
									? 'flex shrink-0 items-center justify-between gap-2 rounded-xl bg-blue-700 px-3 py-2 text-left text-sm font-semibold text-white'
									: 'flex shrink-0 items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800'}
								aria-current={folder.id === selectedFolderId ? 'page' : undefined}
								onclick={() => void selectFolder(folder)}
							>
								<span class="whitespace-nowrap">{folder.name}</span>
								{#if folder.unread_emails > 0}
									<span
										class={folder.id === selectedFolderId
											? 'rounded-full bg-white/20 px-2 py-0.5 text-xs font-semibold'
											: 'rounded-full bg-blue-600/10 px-2 py-0.5 text-xs font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200'}
									>
										{folder.unread_emails}
									</span>
								{/if}
							</button>
						{/each}
					</div>
				</nav>

				<section class="{cardClass} {selectedMessageId ? 'hidden md:block' : ''}">
					<form class="flex gap-2" onsubmit={handleSearch} novalidate>
						<div class="flex-1">
							<label for="mail-search" class="sr-only">Search mail</label>
							<input
								id="mail-search"
								type="search"
								autocomplete="off"
								placeholder="Search mail"
								maxlength="200"
								bind:value={searchInput}
								class="block w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-sm outline-none placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
							/>
						</div>
						<button type="submit" class={smallButtonClass} disabled={listLoading}>Search</button>
						{#if search}
							<button type="button" class={smallButtonClass} disabled={listLoading} onclick={() => void clearSearch()}>
								Clear
							</button>
						{/if}
					</form>

					{#if listError}
						<div role="alert" class="{alertErrorClass} mt-3">{listError}</div>
					{:else if listLoading}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300" role="status">Loading messages…</p>
					{:else if messages.length === 0}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">
							{search ? 'No messages match this search.' : 'This folder is empty.'}
						</p>
					{:else}
						<ul class="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
							{#each messages as message (message.id)}
								<li>
									<button
										type="button"
										class={message.id === selectedMessageId
											? 'w-full rounded-xl bg-blue-50 px-3 py-2.5 text-left dark:bg-slate-800'
											: 'w-full rounded-xl px-3 py-2.5 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/60'}
										aria-pressed={message.id === selectedMessageId}
										onclick={() => void openMessage(message)}
									>
										<div class="flex items-start justify-between gap-2">
											<span
												class={message.unread
													? 'min-w-0 truncate text-sm font-bold text-slate-900 dark:text-white'
													: 'min-w-0 truncate text-sm font-medium text-slate-800 dark:text-slate-200'}
											>
												{senderLabel(message)}
											</span>
											<span class="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
												{formatShortDate(message.received_at ?? message.sent_at)}
											</span>
										</div>
										<p
											class={message.unread
												? 'mt-0.5 truncate text-sm font-semibold text-slate-900 dark:text-white'
												: 'mt-0.5 truncate text-sm text-slate-700 dark:text-slate-200'}
										>
											{#if message.flagged}<span aria-label="Starred" title="Starred">★ </span>{/if}{#if message.has_attachment}<span aria-label="Has attachment" title="Has attachment">📎 </span>{/if}{message.subject || '(no subject)'}
										</p>
										<p class="mt-0.5 line-clamp-2 text-xs leading-5 text-slate-500 dark:text-slate-400">
											{message.preview}
										</p>
									</button>
								</li>
							{/each}
						</ul>
						<div class="mt-3 flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
							<button
								type="button"
								class={smallButtonClass}
								disabled={position === 0 || listLoading}
								onclick={() => void changePage(Math.max(0, position - PAGE_SIZE))}
							>
								Previous
							</button>
							<span>
								{total === 0 ? 0 : position + 1}–{Math.min(position + messages.length, total)} of {total}
							</span>
							<button
								type="button"
								class={smallButtonClass}
								disabled={position + PAGE_SIZE >= total || listLoading}
								onclick={() => void changePage(position + PAGE_SIZE)}
							>
								Next
							</button>
						</div>
					{/if}
				</section>

				<section class="{cardClass} {selectedMessageId ? '' : 'hidden md:block'}">
					{#if detailLoading}
						<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Loading message…</p>
					{:else if detailError}
						<div role="alert" class={alertErrorClass}>{detailError}</div>
					{:else if !detail}
						<p class="text-sm text-slate-500 dark:text-slate-400">
							Select a message to read it.
						</p>
					{:else}
						<button type="button" class="{smallButtonClass} mb-3 md:hidden" onclick={closeDetail}>
							Back to messages
						</button>
						<div class="flex flex-wrap items-start justify-between gap-3">
							<div class="min-w-0">
								<h2 class="break-words text-lg font-bold text-slate-950 dark:text-white">
									{detail.subject || '(no subject)'}
								</h2>
								<p class="mt-1 break-words text-sm text-slate-700 dark:text-slate-200">
									{detail.from.map(addressLabel).join(', ') || 'Unknown sender'}
								</p>
								<p class="mt-0.5 break-words text-xs text-slate-500 dark:text-slate-400">
									To: {detail.to.map(addressLabel).join(', ') || '—'}
									{#if detail.cc.length}
										· Cc: {detail.cc.map(addressLabel).join(', ')}
									{/if}
									{#if detail.bcc.length}
										· Bcc: {detail.bcc.map(addressLabel).join(', ')}
									{/if}
								</p>
								<p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
									{formatDate(detail.received_at ?? detail.sent_at)}
								</p>
							</div>
						</div>

						<div class="mt-4 flex flex-wrap items-center gap-2">
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={replyToMessage}>
								Reply
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={() => void toggleRead()}>
								{detail.unread ? 'Mark read' : 'Mark unread'}
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={() => void toggleFlag()}>
								{detail.flagged ? 'Unstar' : 'Star'}
							</button>
							{#if confirmDelete}
								<button
									type="button"
									class="inline-flex items-center justify-center rounded-lg border border-red-600 bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 disabled:opacity-60"
									disabled={actionBusy}
									onclick={() => void handleDelete()}
								>
									{actionBusy ? 'Working…' : 'Confirm delete'}
								</button>
								<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={() => (confirmDelete = false)}>
									Cancel
								</button>
							{:else}
								<button
									type="button"
									class="inline-flex items-center justify-center rounded-lg border border-red-300 px-2.5 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
									disabled={actionBusy}
									onclick={() => void handleDelete()}
								>
									{selectedFolderRole === 'trash' ? 'Delete permanently' : 'Delete'}
								</button>
							{/if}
						</div>

						{#if folders.length > 1}
							<div class="mt-3 flex flex-wrap items-end gap-2">
								<div>
									<label for="move-message" class="block text-xs font-medium text-slate-600 dark:text-slate-300">
										Move to
									</label>
									<select
										id="move-message"
										bind:value={moveTarget}
										class="mt-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
										disabled={actionBusy}
									>
										{#each folders.filter((folder) => folder.id !== selectedFolderId) as folder (folder.id)}
											<option value={folder.id}>{folder.name}</option>
										{/each}
									</select>
								</div>
								<button type="button" class={smallButtonClass} disabled={actionBusy || !moveTarget} onclick={() => void handleMove()}>
									Move
								</button>
							</div>
						{/if}

						{#if detail.attachments.length > 0}
							<div class="mt-4 rounded-xl border border-slate-200 p-3 dark:border-slate-700">
								<h3 class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
									Attachments ({detail.attachments.length})
								</h3>
								<ul class="mt-2 space-y-1.5">
									{#each detail.attachments as attachment}
										<li>
											<a
												href={mailAttachmentUrl(attachment)}
												class="inline-flex flex-wrap items-center gap-2 text-sm font-medium text-blue-700 hover:underline dark:text-blue-300"
											>
												<span class="break-all">{attachment.name}</span>
												<span class="text-xs font-normal text-slate-500 dark:text-slate-400">
													({formatBytes(attachment.size)}, {attachment.content_type})
												</span>
											</a>
										</li>
									{/each}
								</ul>
								<p class="mt-2 text-[11px] text-amber-700 dark:text-amber-300">
									Attachments are not scanned for malware.
								</p>
							</div>
						{/if}

						<div class="mt-4">
							{#if detail.html_body}
								<div class="mb-2 flex flex-wrap items-center gap-2">
									{#if !allowRemoteImages}
										<button type="button" class={smallButtonClass} onclick={() => (allowRemoteImages = true)}>
											Load remote images
										</button>
										<span class="text-xs text-slate-500 dark:text-slate-400">
											Remote images are blocked by default.
										</span>
									{:else}
										<span class="text-xs text-slate-500 dark:text-slate-400">
											Remote images loaded. HTML is rendered in a sandboxed frame without scripts.
										</span>
									{/if}
								</div>
								<iframe
									title="Message body"
									sandbox=""
									srcdoc={htmlSrcDoc}
									class="min-h-[420px] w-full rounded-xl border border-slate-200 bg-white dark:border-slate-700"
								></iframe>
							{:else}
								<pre class="max-h-[70vh] overflow-auto whitespace-pre-wrap break-words rounded-xl bg-slate-50 p-4 font-sans text-sm leading-6 text-slate-800 dark:bg-slate-950/50 dark:text-slate-100">{detail.text_body || detail.preview}</pre>
							{/if}
						</div>
					{/if}
				</section>
			</div>
		{/if}
	</main>
</div>
