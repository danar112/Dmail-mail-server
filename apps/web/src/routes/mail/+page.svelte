<script lang="ts">
	import { onDestroy, onMount, tick } from 'svelte';
	import { goto } from '$app/navigation';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import { ApiError } from '../../lib/api';
	import {
		applyTheme,
		bulkMailMessages,
		deleteMailDraft,
		deleteMailMessage,
		fetchMailFolders,
		fetchMailLabels,
		fetchMailMessage,
		fetchMailMessages,
		fetchMailPreferences,
		fetchMailSession,
		fetchMailThread,
		fetchRecipientSuggestions,
		mailAttachmentUrl,
		logoutMailbox,
		saveMailDraft,
		sendMailMessage,
		updateMailMessage,
		updateMailPreferences,
		type BulkMailAction,
		type MailAddress,
		type MailFolder,
		type MailLabel,
		type MailMessageDetail,
		type MailMessageSummary,
		type MailPreferences,
		type MailQuickFilter,
		type MailRecipientSuggestion,
		type SaveMailDraftInput
	} from '../../lib/mail';

	const PAGE_SIZE = 25;
	const MAX_ATTACHMENTS = 10;
	const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
	const MAX_ATTACHMENTS_TOTAL_BYTES = 10 * 1024 * 1024;
	const DRAFT_AUTOSAVE_DELAY_MS = 1200;

	type ComposeAttachment = {
		name: string;
		content_type: string;
		size: number;
		data_base64?: string;
		blob_id?: string;
	};

	type ComposeFormat = 'rich' | 'plain';
	type DraftStatus = 'idle' | 'unsaved' | 'saving' | 'saved' | 'error';

	let loading = $state(true);
	let loadError = $state('');
	let userEmail = $state('');

	let folders = $state<MailFolder[]>([]);
	let foldersError = $state('');
	let selectedFolderId = $state('');
	let labels = $state<MailLabel[]>([]);
	let labelsError = $state('');
	let selectedLabelId = $state<number | null>(null);
	let bulkLabelId = $state('');

	let messages = $state<MailMessageSummary[]>([]);
	let total = $state(0);
	let position = $state(0);
	let listLoading = $state(false);
	let listError = $state('');
	let searchInput = $state('');
	let search = $state('');
	let quickFilter = $state<MailQuickFilter>('all');
	let searchInputElement = $state<HTMLInputElement | null>(null);

	let selectedMessageId = $state<string | null>(null);
	let detail = $state<MailMessageDetail | null>(null);
	let detailLoading = $state(false);
	let detailError = $state('');
	let threadMessages = $state<MailMessageSummary[]>([]);
	let threadLoading = $state(false);
	let threadError = $state('');
	let threadRequestId = 0;
	let allowRemoteImages = $state(false);
	let actionError = $state('');
	let actionSuccess = $state('');
	let actionBusy = $state(false);
	let bulkBusy = $state(false);
	let selectedIds = $state<Set<string>>(new Set());
	let confirmBulkDelete = $state(false);
	let moveTarget = $state('');
	let confirmDelete = $state(false);

	let composeOpen = $state(false);
	let composeTo = $state('');
	let composeCc = $state('');
	let composeBcc = $state('');
	let composeSubject = $state('');
	let composeText = $state('');
	let composeHtml = $state('');
	let composeFormat = $state<ComposeFormat>('rich');
	let recipientField = $state<'to' | 'cc' | 'bcc' | null>(null);
	let recipientSuggestions = $state<MailRecipientSuggestion[]>([]);
	let recipientSuggestTimer: ReturnType<typeof setTimeout> | undefined;
	let recipientSuggestRequest = 0;
	let sending = $state(false);
	let composeError = $state('');
	let attachments = $state<ComposeAttachment[]>([]);
	let attachmentError = $state('');
	let fileInput = $state<HTMLInputElement | null>(null);
	let richEditor = $state<HTMLDivElement | null>(null);
	let draftId = $state<string | null>(null);
	let draftStatus = $state<DraftStatus>('idle');
	let draftError = $state('');
	let draftSavedAt = $state('');
	let confirmDiscardDraft = $state(false);
	let preferences = $state<MailPreferences | null>(null);
	let groupingBusy = $state(false);

	let draftRevision = 0;
	let draftSavedRevision = 0;
	let draftTimer: ReturnType<typeof setTimeout> | undefined;
	let draftSavePromise: Promise<boolean> | null = null;
	let composeSession = 0;

	let notificationPermission = $state<'default' | 'granted' | 'denied' | 'unsupported'>('default');
	let notificationRequesting = $state(false);
	let eventSource: EventSource | null = null;
	let fallbackPollTimer: ReturnType<typeof setInterval> | undefined;
	let realtimeRefreshBusy = false;
	const density = $derived(preferences?.density ?? 'comfortable');
	const shortcutsEnabled = $derived(preferences?.keyboard_shortcuts !== false);
	const groupThreads = $derived(preferences?.group_threads !== false);

	const selectedFolder = $derived(folders.find((folder) => folder.id === selectedFolderId));
	const selectedLabel = $derived(
		selectedLabelId === null
			? undefined
			: labels.find((label) => label.id === selectedLabelId)
	);
	const activeFolder = $derived(selectedLabelId === null ? selectedFolder : undefined);
	const selectedFolderRole = $derived(activeFolder?.role ?? null);
	const allPageSelected = $derived(
		messages.length > 0 && messages.every((message) => messageSelected(message))
	);
	const junkFolderId = $derived(folders.find((folder) => folder.role === 'junk')?.id ?? '');
	const trashFolderId = $derived(folders.find((folder) => folder.role === 'trash')?.id ?? '');
	const detailIsSpam = $derived(detail ? detail.mailbox_ids.includes(junkFolderId) : false);
	const detailInTrash = $derived(detail ? detail.mailbox_ids.includes(trashFolderId) : false);
	const htmlSrcDoc = $derived.by(() => {
		if (!detail?.html_body) return '';
		const csp = allowRemoteImages
			? "default-src 'none'; img-src data: https: http:; style-src 'unsafe-inline'; font-src data:;"
			: "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:;";
		return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>body{margin:0;padding:4px;font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.55;color:#0f172a;word-break:break-word;background:transparent}img{max-width:100%;height:auto}a{color:#1d4ed8}@media (prefers-color-scheme: dark){body{color:#e2e8f0}a{color:#93c5fd}}</style></head><body>${detail.html_body}</body></html>`;
	});

	onMount(() => {
		updateNotificationPermission();
		window.addEventListener('keydown', handleShortcutKeydown);
		void initialise();
	});

	onDestroy(() => {
		window.removeEventListener('keydown', handleShortcutKeydown);
		if (recipientSuggestTimer) clearTimeout(recipientSuggestTimer);
		stopRealtime();
	});

	function updateNotificationPermission() {
		if (typeof window === 'undefined' || !('Notification' in window)) {
			notificationPermission = 'unsupported';
			return;
		}
		notificationPermission = Notification.permission as 'default' | 'granted' | 'denied';
	}

	async function requestNotifications() {
		if (notificationPermission !== 'default' || typeof Notification === 'undefined') return;
		notificationRequesting = true;
		try {
			const permission = await Notification.requestPermission();
			notificationPermission = permission;
		} catch {
			actionError = 'Could not request browser notification permission.';
		} finally {
			notificationRequesting = false;
		}
	}

	function startRealtime() {
		stopRealtime();
		if (typeof EventSource === 'undefined') {
			startFallbackPolling();
			return;
		}
		const source = new EventSource('/api/v1/mail/events');
		eventSource = source;
		source.onopen = () => {
			if (eventSource === source) stopFallbackPolling();
		};
		source.addEventListener('mail_changed', () => {
			if (eventSource === source) void handleRealtimeChange();
		});
		source.onerror = () => {
			if (eventSource === source) startFallbackPolling();
		};
	}

	function stopRealtime() {
		if (eventSource) {
			eventSource.close();
			eventSource = null;
		}
		stopFallbackPolling();
	}

	function startFallbackPolling() {
		if (fallbackPollTimer !== undefined) return;
		fallbackPollTimer = setInterval(() => {
			void handleRealtimeChange();
		}, 15000);
	}

	function stopFallbackPolling() {
		if (fallbackPollTimer !== undefined) {
			clearInterval(fallbackPollTimer);
			fallbackPollTimer = undefined;
		}
	}

	function inboxUnreadCount(): number {
		return folders.find((folder) => folder.role === 'inbox')?.unread_emails ?? 0;
	}

	async function handleRealtimeChange() {
		if (realtimeRefreshBusy || loading || !userEmail) return;
		realtimeRefreshBusy = true;
		const beforeUnread = inboxUnreadCount();
		try {
			await loadFolders(false);
			const afterUnread = inboxUnreadCount();
			if (afterUnread > beforeUnread) {
				await notifyNewMail();
			}
		} finally {
			realtimeRefreshBusy = false;
		}
	}

	async function notifyNewMail() {
		if (notificationPermission !== 'granted' || typeof Notification === 'undefined') return;
		let title = 'New mail';
		let body = 'You have new mail in Dmail.';
		const inbox = folders.find((folder) => folder.role === 'inbox');
		if (inbox) {
			try {
				const result = await fetchMailMessages({ mailbox_id: inbox.id, limit: 1 });
				const message = result.items[0];
				if (message) {
					title = `New mail from ${senderLabel(message)}`;
					body = message.subject || '(no subject)';
				}
			} catch {
				// Use the generic notification text if the preview cannot be loaded.
			}
		}
		try {
			const notification = new Notification(title, { body, tag: 'dmail-new-mail' });
			notification.onclick = () => {
				window.focus();
				notification.close();
			};
		} catch {
			// Notification construction may be disallowed by the browser.
		}
	}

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
			await loadLabels();
			startRealtime();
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

	async function loadLabels() {
		try {
			const result = await fetchMailLabels();
			labels = result.items;
			labelsError = '';
			if (
				selectedLabelId !== null &&
				!labels.some((label) => label.id === selectedLabelId)
			) {
				selectedLabelId = null;
			}
		} catch (error) {
			if (await handleAuthError(error)) return;
			labelsError = messageFor(error);
		}
	}

	function messageSelectionIds(message: MailMessageSummary): string[] {
		return message.thread_message_ids && message.thread_message_ids.length > 0
			? message.thread_message_ids
			: [message.id];
	}

	function messageSelected(message: MailMessageSummary): boolean {
		return messageSelectionIds(message).every((id) => selectedIds.has(id));
	}

	function isListMessageUnread(message: MailMessageSummary): boolean {
		return message.thread_unread > 0;
	}

	async function toggleGroupThreads() {
		if (groupingBusy || listLoading) return;
		groupingBusy = true;
		actionError = '';
		actionSuccess = '';
		try {
			const updated = await updateMailPreferences({ group_threads: !groupThreads });
			preferences = updated;
			position = 0;
			selectedMessageId = null;
			detail = null;
			detailError = '';
			clearThreadState();
			clearSelection();
			await loadMessages();
			actionSuccess = updated.group_threads
				? 'Conversation grouping enabled.'
				: 'Conversation grouping disabled.';
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			groupingBusy = false;
		}
	}

	async function loadMessages() {
		if (selectedLabelId === null && !selectedFolderId) {
			messages = [];
			total = 0;
			return;
		}
		listLoading = true;
		listError = '';
		try {
			const result = await fetchMailMessages({
				...(selectedLabelId !== null
					? { label_id: selectedLabelId }
					: { mailbox_id: selectedFolderId }),
				search: search.trim() || undefined,
				quick_filter: quickFilter,
				group_threads: groupThreads,
				limit: PAGE_SIZE,
				position
			});
			messages = result.items;
			total = result.total;
			if (selectedIds.size > 0) {
				const visible = new Set(result.items.flatMap(messageSelectionIds));
				const pruned = new Set([...selectedIds].filter((id) => visible.has(id)));
				if (pruned.size !== selectedIds.size) selectedIds = pruned;
			}
			if (
				selectedMessageId &&
				!result.items.some((message) => message.id === selectedMessageId)
			) {
				selectedMessageId = null;
				detail = null;
				clearThreadState();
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

	async function setQuickFilter(filter: MailQuickFilter) {
		if (quickFilter === filter) return;
		quickFilter = filter;
		position = 0;
		selectedMessageId = null;
		detail = null;
		detailLoading = false;
		detailError = '';
		clearThreadState();
		clearSelection();
		await loadMessages();
	}

	function isEditableTarget(target: EventTarget | null): boolean {
		if (!(target instanceof HTMLElement)) return false;
		return (
			target.isContentEditable ||
			target.tagName === 'INPUT' ||
			target.tagName === 'TEXTAREA' ||
			target.tagName === 'SELECT'
		);
	}

	async function moveMessageSelection(delta: number) {
		if (messages.length === 0) return;
		const currentIndex = messages.findIndex((message) => message.id === selectedMessageId);
		let nextIndex: number;
		if (currentIndex === -1) {
			nextIndex = delta > 0 ? 0 : messages.length - 1;
		} else {
			nextIndex = Math.min(messages.length - 1, Math.max(0, currentIndex + delta));
		}
		if (nextIndex === currentIndex) return;
		const target = messages[nextIndex];
		if (target) await openMessage(target);
	}

	function handleShortcutKeydown(event: KeyboardEvent) {
		if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
		if (event.key === 'Escape') {
			if (composeOpen && !sending) {
				event.preventDefault();
				void closeCompose();
				return;
			}
			if (selectedMessageId) {
				event.preventDefault();
				closeDetail();
				return;
			}
			if (search) {
				event.preventDefault();
				void clearSearch();
				return;
			}
			return;
		}
		if (!shortcutsEnabled || isEditableTarget(event.target)) return;
		if (loading || loadError) return;
		const key = event.key.toLowerCase();
		if (key === 'c' && !composeOpen) {
			event.preventDefault();
			void openCompose();
			return;
		}
		if (composeOpen) return;
		if (key === '/' && !composeOpen) {
			event.preventDefault();
			searchInputElement?.focus();
			return;
		}
		switch (key) {
			case 'j':
				event.preventDefault();
				void moveMessageSelection(1);
				break;
			case 'k':
				event.preventDefault();
				void moveMessageSelection(-1);
				break;
			case 'r':
				if (detail) {
					event.preventDefault();
					replyToMessage();
				}
				break;
			case 'a':
				if (detail) {
					event.preventDefault();
					replyAllToMessage();
				}
				break;
			case 'f':
				if (detail) {
					event.preventDefault();
					forwardMessage();
				}
				break;
			case 'u':
				if (detail) {
					event.preventDefault();
					void toggleRead();
				}
				break;
			case 's':
				if (detail) {
					event.preventDefault();
					void toggleFlag();
				}
				break;
			case 'e':
				if (detail) {
					event.preventDefault();
					archiveDetail();
				}
				break;
		}
	}

	async function selectFolder(folder: MailFolder) {
		if (selectedLabelId === null && selectedFolderId === folder.id) return;
		selectedLabelId = null;
		selectedFolderId = folder.id;
		position = 0;
		selectedMessageId = null;
		detail = null;
		actionError = '';
		actionSuccess = '';
		detailError = '';
		confirmDelete = false;
		clearThreadState();
		clearSelection();
		const nextTarget = folders.find((item) => item.id !== folder.id);
		moveTarget = nextTarget?.id ?? '';
		await loadMessages();
	}

	async function selectLabel(label: MailLabel) {
		if (selectedLabelId === label.id) return;
		selectedLabelId = label.id;
		position = 0;
		selectedMessageId = null;
		detail = null;
		actionError = '';
		actionSuccess = '';
		detailError = '';
		confirmDelete = false;
		clearThreadState();
		clearSelection();
		await loadMessages();
	}

	async function handleSearch(event: SubmitEvent) {
		event.preventDefault();
		search = searchInput.trim();
		position = 0;
		selectedMessageId = null;
		detail = null;
		detailError = '';
		clearThreadState();
		clearSelection();
		await loadMessages();
	}

	async function clearSearch() {
		searchInput = '';
		search = '';
		position = 0;
		clearThreadState();
		clearSelection();
		await loadMessages();
	}

	async function changePage(nextPosition: number) {
		if (nextPosition < 0) return;
		position = nextPosition;
		selectedMessageId = null;
		detail = null;
		clearThreadState();
		clearSelection();
		await loadMessages();
	}

	function clearThreadState() {
		threadRequestId += 1;
		threadMessages = [];
		threadLoading = false;
		threadError = '';
	}

	async function loadThreadMessages(threadId: string) {
		const requestId = ++threadRequestId;
		threadLoading = true;
		threadError = '';
		try {
			const result = await fetchMailThread(threadId);
			if (requestId !== threadRequestId) return;
			threadMessages = result.items;
		} catch (error) {
			if (requestId !== threadRequestId) return;
			if (await handleAuthError(error)) return;
			threadError = messageFor(error);
		} finally {
			if (requestId === threadRequestId) threadLoading = false;
		}
	}

	async function openMessage(message: MailMessageSummary) {
		if (message.is_draft) {
			await openDraft(message.id);
			return;
		}
		const sameThread = detail?.thread_id !== undefined && detail.thread_id === message.thread_id;
		if (!sameThread) clearThreadState();
		selectedMessageId = message.id;
		detailLoading = true;
		detailError = '';
		actionError = '';
		actionSuccess = '';
		confirmDelete = false;
		allowRemoteImages = false;
		if (message.thread_id) void loadThreadMessages(message.thread_id);
		try {
			const loaded = await fetchMailMessage(message.id);
			detail = loaded;
			if (message.unread) {
				try {
					await updateMailMessage(message.id, { read: true });
					detail = { ...loaded, unread: false };
					messages = messages.map((item) => {
						if (item.id === message.id) {
							return {
								...item,
								unread: false,
								thread_unread: Math.max(0, item.thread_unread - 1)
							};
						}
						if (
							item.thread_id &&
							item.thread_id === message.thread_id &&
							item.thread_message_ids.length > 0
						) {
							return { ...item, thread_unread: Math.max(0, item.thread_unread - 1) };
						}
						return item;
					});
					threadMessages = threadMessages.map((item) =>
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
		clearThreadState();
	}

	function clearSelection() {
		selectedIds = new Set();
		confirmBulkDelete = false;
	}

	function toggleMessageSelection(message: MailMessageSummary, selected: boolean) {
		const next = new Set(selectedIds);
		for (const id of messageSelectionIds(message)) {
			if (selected) {
				next.add(id);
			} else {
				next.delete(id);
			}
		}
		selectedIds = next;
		confirmBulkDelete = false;
	}

	function toggleSelectAll() {
		selectedIds = allPageSelected
			? new Set()
			: new Set(messages.flatMap(messageSelectionIds));
		confirmBulkDelete = false;
	}

	function bulkActionDescription(
		action: BulkMailAction,
		folderName: string,
		labelName: string
	): string {
		switch (action) {
			case 'mark_read':
				return 'marked as read';
			case 'mark_unread':
				return 'marked as unread';
			case 'star':
				return 'starred';
			case 'unstar':
				return 'star removed';
			case 'move':
				return `moved to ${folderName}`;
			case 'archive':
				return 'archived';
			case 'spam':
				return 'marked as spam';
			case 'not_spam':
				return 'marked as not spam';
			case 'add_label':
				return `label “${labelName}” added`;
			case 'remove_label':
				return `label “${labelName}” removed`;
			case 'delete':
				return selectedFolderRole === 'trash' ? 'deleted permanently' : 'moved to Trash';
		}
	}

	async function applyBulkAction(
		action: BulkMailAction,
		idsOverride?: string[],
		labelIdOverride?: number
	) {
		const ids = idsOverride ?? [...selectedIds];
		if (ids.length === 0) {
			actionError = 'Select at least one message.';
			return;
		}
		if (action === 'move' && !moveTarget) {
			actionError = 'Choose a destination folder.';
			return;
		}
		let labelId: number | undefined;
		let labelName = '';
		if (action === 'add_label' || action === 'remove_label') {
			labelId = labelIdOverride ?? (bulkLabelId ? Number(bulkLabelId) : undefined);
			const label = labels.find((item) => item.id === labelId);
			if (!label) {
				actionError = 'Choose a label.';
				return;
			}
			labelName = label.name;
		}
		if (action === 'delete' && !idsOverride && !confirmBulkDelete) {
			confirmBulkDelete = true;
			return;
		}
		const targetFolderName =
			folders.find((folder) => folder.id === moveTarget)?.name ?? 'folder';
		bulkBusy = true;
		actionError = '';
		actionSuccess = '';
		confirmBulkDelete = false;
		try {
			let updated = 0;
			for (let index = 0; index < ids.length; index += 100) {
				const result = await bulkMailMessages({
					ids: ids.slice(index, index + 100),
					action,
					mailbox_id: action === 'move' ? moveTarget : undefined,
					label_id: labelId
				});
				updated += result.updated;
			}
			if (selectedMessageId && ids.includes(selectedMessageId)) closeDetail();
			selectedIds = new Set();
			await loadFolders(false);
			actionSuccess = `${updated} message${updated === 1 ? '' : 's'} ${bulkActionDescription(action, targetFolderName, labelName)}.`;
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			bulkBusy = false;
		}
	}

	function archiveDetail() {
		if (detail) void applyBulkAction('archive', [detail.id]);
	}

	function toggleDetailSpam() {
		if (detail) void applyBulkAction(detailIsSpam ? 'not_spam' : 'spam', [detail.id]);
	}

	function messageLabels(message: Pick<MailMessageSummary, 'label_keywords'>): MailLabel[] {
		const keywords = message.label_keywords ?? [];
		return labels.filter((label) => keywords.includes(label.keyword));
	}

	function detailHasLabel(label: MailLabel): boolean {
		return detail?.label_keywords.includes(label.keyword) ?? false;
	}

	async function toggleDetailLabel(label: MailLabel) {
		if (!detail) return;
		const detailId = detail.id;
		const hasLabel = detail.label_keywords.includes(label.keyword);
		bulkBusy = true;
		actionError = '';
		actionSuccess = '';
		try {
			await bulkMailMessages({
				ids: [detailId],
				action: hasLabel ? 'remove_label' : 'add_label',
				label_id: label.id
			});
			const nextKeywords = hasLabel
				? detail.label_keywords.filter((keyword) => keyword !== label.keyword)
				: [...detail.label_keywords, label.keyword];
			detail = { ...detail, label_keywords: nextKeywords };
			messages = messages.map((message) =>
				message.id === detailId ? { ...message, label_keywords: nextKeywords } : message
			);
			actionSuccess = hasLabel
				? `Label “${label.name}” removed.`
				: `Label “${label.name}” added.`;
			if (selectedLabelId === label.id && hasLabel) {
				await loadFolders(false);
			}
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		} finally {
			bulkBusy = false;
		}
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
			threadMessages = threadMessages.map((item) =>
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
			threadMessages = threadMessages.map((item) =>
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
		const permanent = detailInTrash;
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

	function escapeHtml(value: string): string {
		return value
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;')
			.replace(/"/g, '&quot;')
			.replace(/'/g, '&#39;');
	}

	function plainTextToHtml(text: string): string {
		if (!text.trim()) return '';
		return text
			.split(/\n{2,}/)
			.map((block) => block.trim())
			.filter((block) => block.length > 0)
			.map((block) => `<p>${escapeHtml(block).replace(/\n/g, '<br>')}</p>`)
			.join('');
	}

	function addressInput(address: MailAddress): string {
		return address.name ? `${address.name} <${address.email}>` : address.email;
	}

	function addressListInput(addresses: MailAddress[]): string {
		return addresses.map(addressInput).join(', ');
	}

	function clearDraftTimer() {
		if (draftTimer !== undefined) {
			clearTimeout(draftTimer);
			draftTimer = undefined;
		}
	}

	function scheduleDraftTimer() {
		clearDraftTimer();
		if (!composeOpen || !hasDraftContent()) return;
		draftTimer = setTimeout(() => {
			draftTimer = undefined;
			void saveDraftNow();
		}, DRAFT_AUTOSAVE_DELAY_MS);
	}

	function hasDraftContent(): boolean {
		return (
			composeTo.trim().length > 0 ||
			composeCc.trim().length > 0 ||
			composeBcc.trim().length > 0 ||
			composeSubject.trim().length > 0 ||
			composeText.trim().length > 0 ||
			composeHtml.trim().length > 0 ||
			attachments.length > 0
		);
	}

	function markDraftChanged() {
		if (!composeOpen) return;
		draftRevision += 1;
		draftStatus = 'unsaved';
		draftError = '';
		confirmDiscardDraft = false;
		scheduleDraftTimer();
	}

	function draftStatusLabel(): string {
		if (draftStatus === 'saving') return 'Saving draft…';
		if (draftStatus === 'saved') {
			return draftSavedAt ? `Draft saved ${formatDate(draftSavedAt)}` : 'Draft saved';
		}
		if (draftStatus === 'unsaved') return 'Unsaved changes';
		if (draftStatus === 'error') return 'Draft not saved';
		return 'Drafts are saved automatically';
	}

	function attachmentPayload() {
		return attachments.map((item) => ({
			name: item.name,
			content_type: item.content_type,
			...(item.data_base64
				? { data_base64: item.data_base64 }
				: { blob_id: item.blob_id ?? '' })
		}));
	}

	async function syncRichEditor() {
		await tick();
		if (richEditor) {
			richEditor.innerHTML = composeHtml;
		}
	}

	function focusRichEditorEnd() {
		if (!richEditor) return;
		richEditor.focus();
		const selection = window.getSelection();
		if (!selection) return;
		const range = document.createRange();
		range.selectNodeContents(richEditor);
		range.collapse(false);
		selection.removeAllRanges();
		selection.addRange(range);
	}

	function handleRichInput() {
		if (!richEditor) return;
		composeHtml = richEditor.innerHTML;
		composeText = richEditor.innerText.replace(/\r\n/g, '\n').replace(/\n$/, '');
		markDraftChanged();
	}

	async function switchComposeFormat(format: ComposeFormat) {
		if (format === composeFormat) return;
		composeError = '';
		if (format === 'plain') {
			if (richEditor) {
				composeText = richEditor.innerText.replace(/\r\n/g, '\n').replace(/\n$/, '');
			}
			composeFormat = 'plain';
		} else {
			composeHtml = plainTextToHtml(composeText);
			composeFormat = 'rich';
			await syncRichEditor();
			focusRichEditorEnd();
		}
		markDraftChanged();
	}

	function applyRichFormat(command: string, value?: string) {
		if (!richEditor) return;
		richEditor.focus();
		document.execCommand(command, false, value);
		handleRichInput();
	}

	function insertRichLink() {
		const raw = window.prompt('Link URL (https://, http://, or mailto:)');
		if (raw === null) return;
		const url = raw.trim();
		if (!/^(https?:\/\/|mailto:)/i.test(url)) {
			composeError = 'Links must start with http://, https://, or mailto:.';
			return;
		}
		composeError = '';
		applyRichFormat('createLink', url);
	}

	function recipientFieldValue(field: 'to' | 'cc' | 'bcc'): string {
		if (field === 'to') return composeTo;
		if (field === 'cc') return composeCc;
		return composeBcc;
	}

	function setRecipientFieldValue(field: 'to' | 'cc' | 'bcc', value: string): void {
		if (field === 'to') composeTo = value;
		else if (field === 'cc') composeCc = value;
		else composeBcc = value;
		markDraftChanged();
	}

	function recipientSearchTerm(input: string): string {
		const last = input.split(',').pop() ?? input;
		return last.replace(/<[^>]*$/, '').trim().slice(0, 100);
	}

	function clearRecipientSuggestions(): void {
		if (recipientSuggestTimer) {
			clearTimeout(recipientSuggestTimer);
			recipientSuggestTimer = undefined;
		}
		recipientSuggestRequest += 1;
		recipientField = null;
		recipientSuggestions = [];
	}

	function queueRecipientSuggestions(input: string): void {
		if (recipientSuggestTimer) clearTimeout(recipientSuggestTimer);
		const query = recipientSearchTerm(input);
		const request = ++recipientSuggestRequest;
		recipientSuggestTimer = setTimeout(async () => {
			recipientSuggestTimer = undefined;
			try {
				const response = await fetchRecipientSuggestions(query, 8);
				if (request === recipientSuggestRequest) recipientSuggestions = response.items;
			} catch {
				if (request === recipientSuggestRequest) recipientSuggestions = [];
			}
		}, 180);
	}

	function openRecipientSuggestions(field: 'to' | 'cc' | 'bcc'): void {
		recipientField = field;
		queueRecipientSuggestions(recipientFieldValue(field));
	}

	function closeRecipientSuggestions(): void {
		if (recipientSuggestTimer) {
			clearTimeout(recipientSuggestTimer);
			recipientSuggestTimer = undefined;
		}
		recipientSuggestRequest += 1;
		recipientField = null;
		recipientSuggestions = [];
	}

	function handleRecipientInput(field: 'to' | 'cc' | 'bcc', value: string): void {
		setRecipientFieldValue(field, value);
		recipientField = field;
		queueRecipientSuggestions(value);
	}

	function appendRecipientSuggestion(
		field: 'to' | 'cc' | 'bcc',
		suggestion: MailRecipientSuggestion
	): void {
		const current = recipientFieldValue(field);
		const comma = current.lastIndexOf(',');
		const prefix = comma >= 0 ? `${current.slice(0, comma + 1).trimEnd()} ` : '';
		const formatted = suggestion.name
			? `${suggestion.name} <${suggestion.email}>`
			: suggestion.email;
		setRecipientFieldValue(field, `${prefix}${formatted}, `);
		closeRecipientSuggestions();
	}

	function resetComposeState() {
		clearDraftTimer();
		composeSession += 1;
		draftSavePromise = null;
		draftRevision = 0;
		draftSavedRevision = 0;
		composeOpen = false;
		composeTo = '';
		composeCc = '';
		composeBcc = '';
		composeSubject = '';
		composeText = '';
		composeHtml = '';
		composeFormat = 'rich';
		attachments = [];
		attachmentError = '';
		composeError = '';
		clearRecipientSuggestions();
		draftId = null;
		draftStatus = 'idle';
		draftError = '';
		draftSavedAt = '';
		confirmDiscardDraft = false;
		if (fileInput) fileInput.value = '';
	}

	async function openDraft(draftMessageId: string) {
		actionError = '';
		actionSuccess = '';
		try {
			const loaded = await fetchMailMessage(draftMessageId);
			await openComposeFromDraft(loaded);
		} catch (error) {
			if (await handleAuthError(error)) return;
			actionError = messageFor(error);
		}
	}

	async function openComposeFromDraft(draft: MailMessageDetail) {
		clearDraftTimer();
		composeSession += 1;
		draftSavePromise = null;
		composeOpen = true;
		composeError = '';
		attachmentError = '';
		actionError = '';
		actionSuccess = '';
		composeFormat = draft.html_body ? 'rich' : 'plain';
		composeTo = addressListInput(draft.to);
		composeCc = addressListInput(draft.cc);
		composeBcc = addressListInput(draft.bcc);
		composeSubject = draft.subject === '(no subject)' ? '' : draft.subject;
		composeText = draft.text_body ?? draft.preview ?? '';
		composeHtml = draft.html_body ?? '';
		if (composeFormat === 'rich' && !composeHtml) composeHtml = plainTextToHtml(composeText);
		attachments = draft.attachments.map((attachment) => ({
			name: attachment.name,
			content_type: attachment.content_type,
			size: attachment.size,
			blob_id: attachment.blob_id
		}));
		draftId = draft.id;
		draftStatus = 'saved';
		draftError = '';
		draftSavedAt = draft.received_at ?? draft.sent_at ?? new Date().toISOString();
		draftRevision = 0;
		draftSavedRevision = 0;
		confirmDiscardDraft = false;
		selectedMessageId = null;
		detail = null;
		detailError = '';
		confirmDelete = false;
		if (fileInput) fileInput.value = '';
		await syncRichEditor();
	}

	async function openCompose(prefill?: {
		to?: string;
		cc?: string;
		bcc?: string;
		subject?: string;
		body?: string;
	}) {
		clearDraftTimer();
		composeSession += 1;
		draftSavePromise = null;
		composeOpen = true;
		composeError = '';
		attachmentError = '';
		actionError = '';
		actionSuccess = '';
		composeTo = prefill?.to ?? '';
		composeCc = prefill?.cc ?? '';
		composeBcc = prefill?.bcc ?? '';
		composeSubject = prefill?.subject ?? '';
		composeText = withSignature(prefill?.body ?? '');
		composeHtml = plainTextToHtml(composeText);
		composeFormat = 'rich';
		attachments = [];
		draftId = null;
		draftStatus = 'idle';
		draftError = '';
		draftSavedAt = '';
		draftRevision = 0;
		draftSavedRevision = 0;
		confirmDiscardDraft = false;
		if (fileInput) fileInput.value = '';
		await syncRichEditor();
	}

	async function performDraftSave(
		snapshot: SaveMailDraftInput,
		revision: number,
		session: number
	): Promise<boolean> {
		try {
			const saved = await saveMailDraft(snapshot);
			if (session !== composeSession || !composeOpen) return true;
			draftId = saved.id;
			if (revision === draftRevision) {
				attachments = saved.attachments.map((attachment) => ({
					name: attachment.name,
					content_type: attachment.content_type,
					size: attachment.size,
					blob_id: attachment.blob_id
				}));
			}
			draftSavedRevision = Math.max(draftSavedRevision, revision);
			draftSavedAt = saved.saved_at;
			draftStatus = 'saved';
			draftError = '';
			if (draftRevision > draftSavedRevision) scheduleDraftTimer();
			return true;
		} catch (error) {
			if (session !== composeSession || !composeOpen) return true;
			if (error instanceof ApiError && error.status === 401) {
				await handleAuthError(error);
				return false;
			}
			draftStatus = 'error';
			draftError = messageFor(error);
			return false;
		}
	}

	async function saveDraftNow(): Promise<boolean> {
		if (!composeOpen) return true;
		if (draftSavePromise) {
			const pending = draftSavePromise;
			const result = await pending;
			if (draftSavePromise === pending) draftSavePromise = null;
			if (!result) return false;
			if (composeOpen && hasDraftContent() && draftRevision > draftSavedRevision) {
				return saveDraftNow();
			}
			return true;
		}
		if (!hasDraftContent() || draftRevision <= draftSavedRevision) return true;
		const revision = draftRevision;
		const session = composeSession;
		const snapshot: SaveMailDraftInput = {
			draft_id: draftId ?? undefined,
			to: composeTo,
			cc: composeCc,
			bcc: composeBcc,
			subject: composeSubject,
			text_body: composeText,
			html_body: composeFormat === 'rich' ? composeHtml : undefined,
			attachments: attachmentPayload()
		};
		draftStatus = 'saving';
		draftError = '';
		const active = performDraftSave(snapshot, revision, session);
		draftSavePromise = active;
		try {
			return await active;
		} finally {
			if (draftSavePromise === active) draftSavePromise = null;
		}
	}

	async function flushDraft(): Promise<boolean> {
		clearDraftTimer();
		while (composeOpen && hasDraftContent() && draftRevision > draftSavedRevision) {
			const saved = await saveDraftNow();
			if (!saved) return false;
		}
		return true;
	}

	async function closeCompose() {
		if (sending) return;
		clearDraftTimer();
		if (composeOpen && hasDraftContent() && draftRevision > draftSavedRevision) {
			const saved = await flushDraft();
			if (!saved) return;
		}
		if (composeOpen && draftSavePromise) {
			await draftSavePromise;
		}
		if (composeOpen && !hasDraftContent() && draftId) {
			const staleDraftId = draftId;
			try {
				await deleteMailDraft(staleDraftId);
			} catch (error) {
				if (!(error instanceof ApiError && error.status === 404)) {
					if (await handleAuthError(error)) return;
					draftStatus = 'error';
					draftError = messageFor(error);
					return;
				}
			}
		}
		const hadDraft = draftId !== null;
		resetComposeState();
		if (hadDraft) await loadFolders(false);
	}

	async function handleDiscardDraft() {
		if (!confirmDiscardDraft) {
			confirmDiscardDraft = true;
			return;
		}
		clearDraftTimer();
		composeSession += 1;
		draftSavePromise = null;
		const id = draftId;
		draftId = null;
		if (id) {
			try {
				await deleteMailDraft(id);
			} catch (error) {
				if (!(error instanceof ApiError && error.status === 404)) {
					if (await handleAuthError(error)) return;
					draftId = id;
					draftStatus = 'error';
					draftError = messageFor(error);
					confirmDiscardDraft = false;
					return;
				}
			}
		}
		resetComposeState();
		actionSuccess = id ? 'Draft discarded.' : 'Compose cleared.';
		await loadFolders(false);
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
		const next: ComposeAttachment[] = [];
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
		markDraftChanged();
	}

	function removeAttachment(index: number) {
		attachments = attachments.filter((_, itemIndex) => itemIndex !== index);
		attachmentError = '';
		markDraftChanged();
	}

	function replyToMessage() {
		if (!detail) return;
		const from = detail.from[0];
		const to = from ? addressInput(from) : '';
		const subject = detail.subject.toLowerCase().startsWith('re:')
			? detail.subject
			: `Re: ${detail.subject}`;
		const quoted = (detail.text_body ?? detail.preview)
			.split('\n')
			.map((line) => `> ${line}`)
			.join('\n');
		void openCompose({
			to,
			subject,
			body: `\n\nOn ${formatDate(detail.received_at ?? detail.sent_at)}\n${quoted}`
		});
	}

	function replyAllToMessage() {
		if (!detail) return;
		const own = userEmail.trim().toLowerCase();
		const from = detail.from[0];
		const toRecipients: string[] = [];
		const ccRecipients: string[] = [];
		const seen = new Set<string>();
		const add = (target: string[], address: MailAddress, skipOwn: boolean) => {
			const key = address.email.trim().toLowerCase();
			if (!key || seen.has(key) || (skipOwn && key === own)) return;
			seen.add(key);
			target.push(addressInput(address));
		};
		if (from && from.email.toLowerCase() !== own) {
			add(toRecipients, from, false);
		} else {
			for (const address of detail.to) add(toRecipients, address, true);
		}
		for (const address of detail.to) add(ccRecipients, address, true);
		for (const address of detail.cc) add(ccRecipients, address, true);
		if (toRecipients.length === 0 && ccRecipients.length > 0) {
			toRecipients.push(ccRecipients.shift() ?? '');
		}
		const subject = detail.subject.toLowerCase().startsWith('re:')
			? detail.subject
			: `Re: ${detail.subject}`;
		const quoted = (detail.text_body ?? detail.preview)
			.split('\n')
			.map((line) => `> ${line}`)
			.join('\n');
		void openCompose({
			to: toRecipients.join(', '),
			cc: ccRecipients.join(', '),
			subject,
			body: `\n\nOn ${formatDate(detail.received_at ?? detail.sent_at)}\n${quoted}`
		});
	}

	function forwardMessage() {
		if (!detail) return;
		const subject = detail.subject.toLowerCase().startsWith('fwd:')
			? detail.subject
			: `Fwd: ${detail.subject}`;
		const headerLines = [
			'---------- Forwarded message ----------',
			`From: ${detail.from.map(addressLabel).join(', ') || 'Unknown sender'}`,
			`Date: ${formatDate(detail.received_at ?? detail.sent_at)}`,
			`Subject: ${detail.subject || '(no subject)'}`,
			`To: ${detail.to.map(addressLabel).join(', ') || '—'}`
		];
		if (detail.cc.length > 0) {
			headerLines.push(`Cc: ${detail.cc.map(addressLabel).join(', ')}`);
		}
		const original = detail.text_body ?? detail.preview;
		void openCompose({
			subject,
			body: `${headerLines.join('\n')}\n\n${original}`
		});
	}

	async function handleSend(event: SubmitEvent) {
		event.preventDefault();
		composeError = '';
		if (!composeTo.trim()) {
			composeError = 'Add at least one recipient.';
			return;
		}
		if (!composeText.trim()) {
			composeError = 'Write a message body.';
			return;
		}
		sending = true;
		clearDraftTimer();
		try {
			if (draftSavePromise) await draftSavePromise;
			const draftToClean = draftId;
			const result = await sendMailMessage({
				to: composeTo,
				cc: composeCc,
				bcc: composeBcc,
				subject: composeSubject,
				text_body: composeText,
				html_body: composeFormat === 'rich' && composeHtml.trim() ? composeHtml : undefined,
				draft_id: draftToClean ?? undefined,
				attachments: attachmentPayload()
			});
			resetComposeState();
			actionSuccess = result.message;
			await loadFolders();
		} catch (error) {
			if (await handleAuthError(error)) return;
			composeError = messageFor(error);
			if (composeOpen && draftRevision > draftSavedRevision) scheduleDraftTimer();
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
	const toolbarButtonClass =
		'rounded-md px-2 py-1 text-xs font-semibold text-slate-700 transition hover:bg-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:text-slate-200 dark:hover:bg-slate-700';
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

<div class="dmail-mail min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100" data-density={density}>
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
				{#if notificationPermission !== 'unsupported'}
					<button
						type="button"
						class="{secondaryButtonClass} px-3 py-1.5 text-xs"
						disabled={notificationRequesting || notificationPermission !== 'default'}
						onclick={() => void requestNotifications()}
					>
						{notificationPermission === 'granted'
							? 'Notifications on'
							: notificationPermission === 'denied'
								? 'Notifications blocked'
								: notificationRequesting
									? 'Requesting…'
									: 'Enable notifications'}
					</button>
				{/if}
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
						{selectedLabel?.name ?? selectedFolder?.name ?? 'Mailbox'} · {total} {groupThreads ? 'conversation' : 'message'}{total === 1 ? '' : 's'}
					</p>
				</div>
				<button type="button" class={primaryButtonClass} onclick={() => void openCompose()}>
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
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div>
							<h2 class="text-base font-semibold text-slate-950 dark:text-white">
								{draftId ? 'Edit draft' : 'New message'}
							</h2>
							<p
								class="mt-0.5 text-xs text-slate-500 dark:text-slate-400"
								role="status"
								aria-live="polite"
							>
								{draftStatusLabel()}
							</p>
						</div>
						<button
							type="button"
							class="{smallButtonClass}"
							disabled={sending}
							onclick={() => void closeCompose()}
						>
							Close
						</button>
					</div>
					<form class="mt-4 grid gap-3 md:grid-cols-2" onsubmit={handleSend} novalidate>
						{#if composeError}
							<div role="alert" class="{alertErrorClass} md:col-span-2">{composeError}</div>
						{/if}
						{#if draftError}
							<div role="alert" class="{alertErrorClass} md:col-span-2">{draftError}</div>
						{/if}
						<div class="relative">
							<label for="compose-to" class={labelClass}>To</label>
							<input
								id="compose-to"
								type="text"
								autocomplete="off"
								placeholder="alice@example.com, Bob <bob@example.net>"
								value={composeTo}
								oninput={(event) => handleRecipientInput('to', event.currentTarget.value)}
								onfocus={() => openRecipientSuggestions('to')}
								onblur={closeRecipientSuggestions}
								class={inputClass}
								disabled={sending}
							/>
							{#if recipientField === 'to' && recipientSuggestions.length > 0}
								<div class="absolute z-20 mt-1 max-h-56 w-full overflow-y-auto rounded-xl border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900">
									{#each recipientSuggestions as suggestion (suggestion.email)}
										<button
											type="button"
											class="block w-full rounded-lg px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
											onmousedown={(event) => event.preventDefault()}
											onclick={() => appendRecipientSuggestion('to', suggestion)}
										>
											<span class="block font-medium">{suggestion.name ?? suggestion.email}</span>
											<span class="block text-xs text-slate-500 dark:text-slate-400">
												{suggestion.email} · used {suggestion.use_count}×
											</span>
										</button>
									{/each}
								</div>
							{/if}
						</div>
						<div>
							<label for="compose-subject" class={labelClass}>Subject</label>
							<input
								id="compose-subject"
								type="text"
								autocomplete="off"
								maxlength="500"
								bind:value={composeSubject}
								oninput={() => markDraftChanged()}
								class={inputClass}
								disabled={sending}
							/>
						</div>
						<div class="relative">
							<label for="compose-cc" class={labelClass}>Cc (optional)</label>
							<input
								id="compose-cc"
								type="text"
								autocomplete="off"
								value={composeCc}
								oninput={(event) => handleRecipientInput('cc', event.currentTarget.value)}
								onfocus={() => openRecipientSuggestions('cc')}
								onblur={closeRecipientSuggestions}
								class={inputClass}
								disabled={sending}
							/>
							{#if recipientField === 'cc' && recipientSuggestions.length > 0}
								<div class="absolute z-20 mt-1 max-h-56 w-full overflow-y-auto rounded-xl border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900">
									{#each recipientSuggestions as suggestion (suggestion.email)}
										<button
											type="button"
											class="block w-full rounded-lg px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
											onmousedown={(event) => event.preventDefault()}
											onclick={() => appendRecipientSuggestion('cc', suggestion)}
										>
											<span class="block font-medium">{suggestion.name ?? suggestion.email}</span>
											<span class="block text-xs text-slate-500 dark:text-slate-400">
												{suggestion.email} · used {suggestion.use_count}×
											</span>
										</button>
									{/each}
								</div>
							{/if}
						</div>
						<div class="relative">
							<label for="compose-bcc" class={labelClass}>Bcc (optional)</label>
							<input
								id="compose-bcc"
								type="text"
								autocomplete="off"
								value={composeBcc}
								oninput={(event) => handleRecipientInput('bcc', event.currentTarget.value)}
								onfocus={() => openRecipientSuggestions('bcc')}
								onblur={closeRecipientSuggestions}
								class={inputClass}
								disabled={sending}
							/>
							{#if recipientField === 'bcc' && recipientSuggestions.length > 0}
								<div class="absolute z-20 mt-1 max-h-56 w-full overflow-y-auto rounded-xl border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900">
									{#each recipientSuggestions as suggestion (suggestion.email)}
										<button
											type="button"
											class="block w-full rounded-lg px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
											onmousedown={(event) => event.preventDefault()}
											onclick={() => appendRecipientSuggestion('bcc', suggestion)}
										>
											<span class="block font-medium">{suggestion.name ?? suggestion.email}</span>
											<span class="block text-xs text-slate-500 dark:text-slate-400">
												{suggestion.email} · used {suggestion.use_count}×
											</span>
										</button>
									{/each}
								</div>
							{/if}
						</div>
						<div class="md:col-span-2">
							<div class="flex flex-wrap items-center justify-between gap-2">
								{#if composeFormat === 'plain'}
									<label for="compose-body" class={labelClass}>Message</label>
								{:else}
									<span id="compose-body-label" class={labelClass}>Message</span>
								{/if}
								<div
									class="inline-flex rounded-lg border border-slate-300 bg-slate-100 p-0.5 dark:border-slate-700 dark:bg-slate-900"
									role="group"
									aria-label="Message format"
								>
									<button
										type="button"
										class={composeFormat === 'rich'
											? 'rounded-md bg-blue-700 px-2.5 py-1 text-xs font-semibold text-white'
											: 'rounded-md px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-white dark:text-slate-300 dark:hover:bg-slate-800'}
										aria-pressed={composeFormat === 'rich'}
										disabled={sending}
										onclick={() => void switchComposeFormat('rich')}
									>
										Rich text
									</button>
									<button
										type="button"
										class={composeFormat === 'plain'
											? 'rounded-md bg-blue-700 px-2.5 py-1 text-xs font-semibold text-white'
											: 'rounded-md px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-white dark:text-slate-300 dark:hover:bg-slate-800'}
										aria-pressed={composeFormat === 'plain'}
										disabled={sending}
										onclick={() => void switchComposeFormat('plain')}
									>
										Plain text
									</button>
								</div>
							</div>
							{#if composeFormat === 'rich'}
								<div class="mt-1.5 overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm focus-within:border-blue-500 focus-within:ring-2 focus-within:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950/60">
									<div
										class="flex flex-wrap gap-1 border-b border-slate-200 bg-slate-50 p-1.5 dark:border-slate-800 dark:bg-slate-900/70"
										role="toolbar"
										aria-label="Formatting toolbar"
									>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Bold"
											title="Bold"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('bold')}
										>
											Bold
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Italic"
											title="Italic"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('italic')}
										>
											Italic
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Underline"
											title="Underline"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('underline')}
										>
											Underline
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Bulleted list"
											title="Bulleted list"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('insertUnorderedList')}
										>
											• List
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Numbered list"
											title="Numbered list"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('insertOrderedList')}
										>
											1. List
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Insert link"
											title="Insert link"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={insertRichLink}
										>
											Link
										</button>
										<button
											type="button"
											class={toolbarButtonClass}
											aria-label="Clear formatting"
											title="Clear formatting"
											disabled={sending}
											onmousedown={(event) => event.preventDefault()}
											onclick={() => applyRichFormat('removeFormat')}
										>
											Clear formatting
										</button>
									</div>
									<div
										bind:this={richEditor}
										contenteditable="true"
										role="textbox"
										aria-multiline="true"
										aria-labelledby="compose-body-label"
										spellcheck="true"
										oninput={handleRichInput}
										class="min-h-[180px] w-full px-3.5 py-2.5 text-sm leading-6 text-slate-900 outline-none dark:text-slate-100"
									></div>
								</div>
							{:else}
								<textarea
									id="compose-body"
									rows="8"
									bind:value={composeText}
									oninput={() => markDraftChanged()}
									class={inputClass}
									disabled={sending}
								></textarea>
							{/if}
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
						<div class="flex flex-wrap items-center gap-2 md:col-span-2">
							<button type="submit" class={primaryButtonClass} disabled={sending}>
								{sending ? 'Sending…' : 'Send message'}
							</button>
							<button
								type="button"
								class={secondaryButtonClass}
								disabled={sending}
								onclick={() => void closeCompose()}
							>
								Close
							</button>
							<button
								type="button"
								class="inline-flex items-center justify-center rounded-xl border border-red-300 px-3 py-2 text-sm font-semibold text-red-700 transition hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
								disabled={sending || !hasDraftContent()}
								onclick={() => void handleDiscardDraft()}
							>
								{confirmDiscardDraft ? 'Confirm discard' : 'Discard draft'}
							</button>
							{#if confirmDiscardDraft}
								<button
									type="button"
									class={secondaryButtonClass}
									disabled={sending}
									onclick={() => (confirmDiscardDraft = false)}
								>
									Cancel discard
								</button>
							{/if}
							<span class="self-center text-xs text-slate-500 dark:text-slate-400">
								Rich or plain text; drafts save automatically to Drafts.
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
								class={selectedLabelId === null && folder.id === selectedFolderId
									? 'flex shrink-0 items-center justify-between gap-2 rounded-xl bg-blue-700 px-3 py-2 text-left text-sm font-semibold text-white'
									: 'flex shrink-0 items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800'}
								aria-current={selectedLabelId === null && folder.id === selectedFolderId ? 'page' : undefined}
								onclick={() => void selectFolder(folder)}
							>
								<span class="whitespace-nowrap">{folder.name}</span>
								{#if folder.unread_emails > 0}
									<span
										class={selectedLabelId === null && folder.id === selectedFolderId
											? 'rounded-full bg-white/20 px-2 py-0.5 text-xs font-semibold'
											: 'rounded-full bg-blue-600/10 px-2 py-0.5 text-xs font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200'}
									>
										{folder.unread_emails}
									</span>
								{/if}
							</button>
						{/each}
					</div>
					{#if labels.length > 0}
						<h2 class="mt-4 hidden text-xs font-semibold uppercase tracking-wide text-slate-500 lg:block dark:text-slate-400">
							Labels
						</h2>
						<div class="mt-3 flex flex-wrap gap-2 lg:flex-col" aria-label="Mail labels">
							{#each labels as label (label.id)}
								<button
									type="button"
									class={selectedLabelId === label.id
										? 'flex shrink-0 items-center gap-2 rounded-xl bg-blue-700 px-3 py-2 text-left text-sm font-semibold text-white'
										: 'flex shrink-0 items-center gap-2 rounded-xl px-3 py-2 text-left text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800'}
									aria-current={selectedLabelId === label.id ? 'page' : undefined}
									onclick={() => void selectLabel(label)}
								>
									<span class="truncate">{label.name}</span>
								</button>
							{/each}
						</div>
					{:else if labelsError}
						<p class="mt-3 text-xs text-red-700 dark:text-red-300">{labelsError}</p>
					{:else}
						<p class="mt-4 hidden text-xs text-slate-500 lg:block dark:text-slate-400">
							Create labels in <a href="/account" class="underline">Account</a>.
						</p>
					{/if}
					{#if shortcutsEnabled}
						<details class="mt-4 text-xs text-slate-600 dark:text-slate-300">
							<summary class="cursor-pointer font-semibold text-slate-700 dark:text-slate-200">
								Keyboard shortcuts
							</summary>
							<dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-2 gap-y-1">
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">c</kbd></dt><dd>Compose</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">/</kbd></dt><dd>Focus search</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">j</kbd>/<kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">k</kbd></dt><dd>Next / previous message</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">r</kbd></dt><dd>Reply</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">a</kbd></dt><dd>Reply all</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">f</kbd></dt><dd>Forward</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">u</kbd></dt><dd>Read / unread</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">s</kbd></dt><dd>Star / unstar</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">e</kbd></dt><dd>Archive</dd>
								<dt><kbd class="rounded border border-slate-300 px-1 dark:border-slate-600">Esc</kbd></dt><dd>Close / clear</dd>
							</dl>
						</details>
					{/if}
				</nav>

				<section class="{cardClass} {selectedMessageId ? 'hidden md:block' : ''}">
					<form class="flex gap-2" onsubmit={handleSearch} novalidate>
						<div class="flex-1">
							<label for="mail-search" class="sr-only">Search mail</label>
							<input
								id="mail-search"
								bind:this={searchInputElement}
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

					<div class="mt-2 flex flex-wrap items-center justify-between gap-1.5">
						<div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Quick filters">
							{#each [{ value: 'all', label: 'All' }, { value: 'unread', label: 'Unread' }, { value: 'flagged', label: 'Starred' }, { value: 'attachments', label: 'Attachments' }] as filter (filter.value)}
								<button
									type="button"
									class={quickFilter === filter.value
										? 'rounded-full bg-blue-700 px-2.5 py-1 text-xs font-semibold text-white'
										: 'rounded-full border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'}
									aria-pressed={quickFilter === filter.value}
									disabled={listLoading || bulkBusy}
									onclick={() => void setQuickFilter(filter.value as MailQuickFilter)}
								>
									{filter.label}
								</button>
							{/each}
						</div>
						<button
							type="button"
							class={groupThreads
								? 'rounded-full bg-blue-700 px-2.5 py-1 text-xs font-semibold text-white disabled:opacity-60'
								: 'rounded-full border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-60 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'}
							aria-pressed={groupThreads}
							title="Group messages from the same conversation into one list row"
							disabled={listLoading || bulkBusy || groupingBusy}
							onclick={() => void toggleGroupThreads()}
						>
							{groupingBusy ? 'Updating…' : groupThreads ? 'Grouped' : 'Ungrouped'}
						</button>
					</div>

					{#if selectedIds.size > 0}
						<div
							class="mt-3 rounded-xl border border-blue-200 bg-blue-50/70 p-2 dark:border-blue-900/60 dark:bg-blue-950/30"
							role="region"
							aria-label="Bulk message actions"
						>
							<div class="flex flex-wrap items-center justify-between gap-2">
								<span class="text-xs font-semibold text-blue-900 dark:text-blue-200">
									{selectedIds.size} selected
								</span>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={clearSelection}
								>
									Clear selection
								</button>
							</div>
							<div class="mt-2 flex flex-wrap items-center gap-1.5">
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() => void applyBulkAction('mark_read')}
								>
									Mark read
								</button>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() => void applyBulkAction('mark_unread')}
								>
									Mark unread
								</button>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() => void applyBulkAction('star')}
								>
									Star
								</button>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() => void applyBulkAction('unstar')}
								>
									Unstar
								</button>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() => void applyBulkAction('archive')}
								>
									Archive
								</button>
								<label for="bulk-move-target" class="sr-only">Bulk move destination</label>
								<select
									id="bulk-move-target"
									bind:value={moveTarget}
									class="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
									disabled={bulkBusy || folders.length < 2}
								>
									{#each folders.filter((folder) => selectedLabelId !== null || folder.id !== selectedFolderId) as folder (folder.id)}
										<option value={folder.id}>{folder.name}</option>
									{/each}
								</select>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy || !moveTarget}
									onclick={() => void applyBulkAction('move')}
								>
									Move
								</button>
								<button
									type="button"
									class={smallButtonClass}
									disabled={bulkBusy}
									onclick={() =>
										void applyBulkAction(selectedFolderRole === 'junk' ? 'not_spam' : 'spam')}
								>
									{selectedFolderRole === 'junk' ? 'Not spam' : 'Mark spam'}
								</button>
								{#if labels.length > 0}
									<label for="bulk-label" class="sr-only">Bulk label</label>
									<select
										id="bulk-label"
										bind:value={bulkLabelId}
										class="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-100"
										disabled={bulkBusy}
									>
										<option value="">Label…</option>
										{#each labels as label (label.id)}
											<option value={String(label.id)}>{label.name}</option>
										{/each}
									</select>
									<button
										type="button"
										class={smallButtonClass}
										disabled={bulkBusy || !bulkLabelId}
										onclick={() => void applyBulkAction('add_label')}
									>
										Add label
									</button>
									<button
										type="button"
										class={smallButtonClass}
										disabled={bulkBusy || !bulkLabelId}
										onclick={() => void applyBulkAction('remove_label')}
									>
										Remove label
									</button>
								{/if}
								{#if confirmBulkDelete}
									<button
										type="button"
										class="inline-flex items-center justify-center rounded-lg border border-red-600 bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-red-700 disabled:opacity-60"
										disabled={bulkBusy}
										onclick={() => void applyBulkAction('delete')}
									>
										{bulkBusy ? 'Deleting…' : 'Confirm delete'}
									</button>
									<button
										type="button"
										class={smallButtonClass}
										disabled={bulkBusy}
										onclick={() => (confirmBulkDelete = false)}
									>
										Cancel
									</button>
								{:else}
									<button
										type="button"
										class="inline-flex items-center justify-center rounded-lg border border-red-300 px-2.5 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-50 disabled:opacity-60 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/40"
										disabled={bulkBusy}
										onclick={() => void applyBulkAction('delete')}
									>
										{selectedFolderRole === 'trash' ? 'Delete permanently' : 'Delete'}
									</button>
								{/if}
							</div>
						</div>
					{/if}

					{#if listError}
						<div role="alert" class="{alertErrorClass} mt-3">{listError}</div>
					{:else if listLoading}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300" role="status">Loading messages…</p>
					{:else if messages.length === 0}
						<p class="mt-4 text-sm text-slate-600 dark:text-slate-300">
							{search
								? 'No messages match this search.'
								: quickFilter !== 'all'
									? 'No messages match this quick filter.'
									: 'This folder is empty.'}
						</p>
					{:else}
						<div class="mt-3 flex items-center justify-between gap-2">
							<label class="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300">
								<input
									type="checkbox"
									class="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
									checked={allPageSelected}
									onchange={toggleSelectAll}
									disabled={bulkBusy || listLoading}
									aria-label="Select all messages on this page"
								/>
								<span>Select all on page</span>
							</label>
						</div>
						<ul class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
							{#each messages as message (message.id)}
								<li class="flex items-start gap-1">
									<input
										type="checkbox"
										class="ml-1 mt-3 h-4 w-4 shrink-0 rounded border-slate-300 text-blue-700 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-950"
										checked={messageSelected(message)}
										onchange={(event) =>
											toggleMessageSelection(
												message,
												(event.currentTarget as HTMLInputElement).checked
											)}
										disabled={bulkBusy}
										aria-label={`Select ${senderLabel(message)}: ${message.subject || '(no subject)'}`}
									/>
									<button
										type="button"
										class={message.id === selectedMessageId
											? 'mail-list-row min-w-0 flex-1 rounded-xl bg-blue-50 px-3 py-2.5 text-left dark:bg-slate-800'
											: 'mail-list-row min-w-0 flex-1 rounded-xl px-3 py-2.5 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/60'}
										aria-pressed={message.id === selectedMessageId}
										onclick={() => void openMessage(message)}
									>
										<div class="flex items-start justify-between gap-2">
											<span class="flex min-w-0 items-center gap-1.5">
												<span
													class={isListMessageUnread(message)
														? 'min-w-0 truncate text-sm font-bold text-slate-900 dark:text-white'
														: 'min-w-0 truncate text-sm font-medium text-slate-800 dark:text-slate-200'}
												>
													{senderLabel(message)}
												</span>
												{#if message.thread_count > 1}
													<span
														class="shrink-0 rounded-full bg-slate-200 px-1.5 py-0.5 text-[10px] font-semibold text-slate-700 dark:bg-slate-700 dark:text-slate-200"
														title={`Conversation with ${message.thread_count} messages${message.thread_unread > 0 ? `, ${message.thread_unread} unread` : ''}`}
													>
														{message.thread_count} msgs{#if message.thread_unread > 0} · {message.thread_unread} unread{/if}
													</span>
												{/if}
											</span>
											<span class="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
												{formatShortDate(message.received_at ?? message.sent_at)}
											</span>
										</div>
										<p
											class={isListMessageUnread(message)
												? 'mt-0.5 truncate text-sm font-semibold text-slate-900 dark:text-white'
												: 'mt-0.5 truncate text-sm text-slate-700 dark:text-slate-200'}
										>
											{#if message.flagged}<span aria-label="Starred" title="Starred">★ </span>{/if}{#if message.is_draft}<span class="mr-1 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-800 dark:bg-amber-950/60 dark:text-amber-200">Draft</span>{/if}{#if message.has_attachment}<span aria-label="Has attachment" title="Has attachment">📎 </span>{/if}{message.subject || '(no subject)'}
										</p>
										<p class="mail-list-preview mt-0.5 line-clamp-2 text-xs leading-5 text-slate-500 dark:text-slate-400">
											{message.preview}
										</p>
										{#if messageLabels(message).length > 0}
											<div class="mt-1 flex flex-wrap gap-1">
												{#each messageLabels(message) as label (label.id)}
													<span class="rounded bg-blue-50 px-1.5 py-0.5 text-[10px] font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200">
														{label.name}
													</span>
												{/each}
											</div>
										{/if}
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
								<div class="mt-2 flex flex-wrap items-center gap-1.5">
									<span class="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
										Labels
									</span>
									{#if labels.length === 0}
										<span class="text-[11px] text-slate-500 dark:text-slate-400">
											None defined in Account
										</span>
									{:else}
										{#each labels as label (label.id)}
											<button
												type="button"
												class={detailHasLabel(label)
													? 'rounded-full bg-blue-700 px-2 py-0.5 text-[11px] font-semibold text-white disabled:opacity-60'
													: 'rounded-full border border-slate-300 px-2 py-0.5 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-60 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'}
												aria-pressed={detailHasLabel(label)}
												disabled={bulkBusy}
												onclick={() => void toggleDetailLabel(label)}
											>
												{detailHasLabel(label) ? `✓ ${label.name}` : `+ ${label.name}`}
											</button>
										{/each}
									{/if}
								</div>
							</div>
						</div>

						{#if threadLoading && threadMessages.length === 0}
							<p class="mt-3 text-xs text-slate-500 dark:text-slate-400" role="status">
								Loading conversation…
							</p>
						{:else if threadError}
							<p class="mt-3 text-xs text-red-700 dark:text-red-300" role="alert">
								{threadError}
							</p>
						{:else if threadMessages.length > 1}
							<section
								class="mt-3 overflow-hidden rounded-xl border border-slate-200 dark:border-slate-700"
								aria-label="Conversation"
							>
								<h3 class="border-b border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-400">
									Conversation ({threadMessages.length} messages)
								</h3>
								<ul class="divide-y divide-slate-100 dark:divide-slate-800">
									{#each threadMessages as threadItem (threadItem.id)}
										<li>
											{#if threadItem.id === detail.id}
												<div class="bg-blue-50 px-3 py-2 dark:bg-slate-800" aria-current="true">
													<div class="flex items-start justify-between gap-2">
														<span class="min-w-0 truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
															{senderLabel(threadItem)}
														</span>
														<span class="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
															{formatDate(threadItem.received_at ?? threadItem.sent_at)}
														</span>
													</div>
													<p class="mt-0.5 truncate text-xs text-slate-700 dark:text-slate-200">
														{threadItem.subject || '(no subject)'}
													</p>
												</div>
											{:else}
												<button
													type="button"
													class="w-full px-3 py-2 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/60"
													onclick={() => void openMessage(threadItem)}
												>
													<div class="flex items-start justify-between gap-2">
														<span
															class={threadItem.unread
																? 'min-w-0 truncate text-xs font-bold text-slate-900 dark:text-white'
																: 'min-w-0 truncate text-xs font-medium text-slate-800 dark:text-slate-200'}
														>
															{senderLabel(threadItem)}
														</span>
														<span class="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
															{formatDate(threadItem.received_at ?? threadItem.sent_at)}
														</span>
													</div>
													<p class="mt-0.5 truncate text-xs text-slate-700 dark:text-slate-200">
														{threadItem.subject || '(no subject)'}
													</p>
													<p class="mt-0.5 line-clamp-1 text-[11px] text-slate-500 dark:text-slate-400">
														{threadItem.preview}
													</p>
												</button>
											{/if}
										</li>
									{/each}
								</ul>
							</section>
						{/if}

						<div class="mt-4 flex flex-wrap items-center gap-2">
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={replyToMessage}>
								Reply
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={replyAllToMessage}>
								Reply all
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={forwardMessage}>
								Forward
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={() => void toggleRead()}>
								{detail.unread ? 'Mark read' : 'Mark unread'}
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy} onclick={() => void toggleFlag()}>
								{detail.flagged ? 'Unstar' : 'Star'}
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy || bulkBusy} onclick={archiveDetail}>
								Archive
							</button>
							<button type="button" class={smallButtonClass} disabled={actionBusy || bulkBusy} onclick={toggleDetailSpam}>
								{detailIsSpam ? 'Not spam' : 'Mark spam'}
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
									{detailInTrash ? 'Delete permanently' : 'Delete'}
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
										{#each folders.filter((folder) => selectedLabelId !== null || folder.id !== selectedFolderId) as folder (folder.id)}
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
