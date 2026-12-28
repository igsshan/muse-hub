<script setup lang="ts">import { t as i18nText } from '@/i18n'

import { computed, nextTick, ref, watch } from 'vue'
import { Plus } from 'lucide-vue-next'
import { channelApi } from '@/api/channels'
import ChatComposer from '@/components/chat/ChatComposer.vue'
import ChatHeader from '@/components/chat/ChatHeader.vue'
import ChatSearchBar from '@/components/chat/ChatSearchBar.vue'
import ChatMessageFeed from '@/components/chat/ChatMessageFeed.vue'
import LiveProgressBar from '@/components/chat/LiveProgressBar.vue'
import MediaLightboxModal from '@/components/chat/MediaLightboxModal.vue'
import { useWsStore } from '@/stores/ws'
import type { AgentOut, ChannelOut, InteractionOut, MessageOut, MetaSessionItem, TaskOut } from '@/types/muse'

const props = defineProps<{
  channel: ChannelOut | null
  messages: MessageOut[]
  agents: AgentOut[]
  tasks: TaskOut[]
  interactions: InteractionOut[]
  ownerName: string
  hasMoreMessages?: boolean
  loadingOlder?: boolean
  loadingMessages?: boolean
}>()

const sideChats = ref<MetaSessionItem[]>([])
const activeSideChatId = ref<string | null>(null)
const sideChatMessages = ref<MessageOut[]>([])
const sideChatLoading = ref(false)
const sideChatBusy = ref(false)
const isMuseDm = computed(() => props.channel?.channel_type === 'dm' && props.channel.members.some((member) => props.agents.find((agent) => agent.id === member.agent_id)?.transport === 'muse_direct'))
const displayMessages = computed(() => isMuseDm.value ? sideChatMessages.value : props.messages)

async function loadSideChats(channelId: number) {
  sideChatLoading.value = true
  try {
    const result = await channelApi.listSideChats(channelId)
    if (props.channel?.id !== channelId) return
    sideChats.value = result.sessions
    const selected = result.session_id && result.sessions.some((row) => row.session_id === result.session_id)
      ? result.session_id : result.sessions[0]?.session_id ?? null
    if (selected && selected !== result.session_id) await channelApi.selectSideChat(channelId, selected)
    activeSideChatId.value = selected
    if (selected) await loadSideChatMessages(channelId, selected)
    else sideChatMessages.value = []
  } finally {
    sideChatLoading.value = false
  }
}

async function loadSideChatMessages(channelId: number, sessionId: string) {
  const result = await channelApi.sideChatMessages(channelId, sessionId)
  if (props.channel?.id === channelId && activeSideChatId.value === sessionId) sideChatMessages.value = result.items
}

async function chooseSideChat(sessionId: string) {
  if (!props.channel || sideChatBusy.value || sessionId === activeSideChatId.value) return
  sideChatBusy.value = true
  try {
    await channelApi.selectSideChat(props.channel.id, sessionId)
    activeSideChatId.value = sessionId
    sideChatMessages.value = []
    await loadSideChatMessages(props.channel.id, sessionId)
  } finally {
    sideChatBusy.value = false
  }
}

async function createSideChat() {
  if (!props.channel || sideChatBusy.value) return
  sideChatBusy.value = true
  try {
    const result = await channelApi.createSideChat(props.channel.id)
    await loadSideChats(props.channel.id)
    if (!sideChats.value.some((item) => item.session_id === result.session_id)) {
      sideChats.value.unshift({ session_id: result.session_id, title: 'Muse Hub 旁聊', snippet: '', is_primary: false, updated_at_ms: Date.now() })
    }
    activeSideChatId.value = result.session_id
    await loadSideChatMessages(props.channel.id, result.session_id)
  } finally {
    sideChatBusy.value = false
  }
}

async function onSend(payload: { content: string; mode: 'chat' | 'discuss'; attachmentIds: string[]; onFail?: () => void }) {
  if (isMuseDm.value && !activeSideChatId.value && props.channel) {
    try {
      await createSideChat()
    } catch {
      payload.onFail?.()
      return
    }
  }
  emit('send', payload)
}

watch([() => props.channel?.id, () => props.agents.length], ([channelId]) => {
  sideChats.value = []
  sideChatMessages.value = []
  activeSideChatId.value = null
  if (channelId && isMuseDm.value) void loadSideChats(channelId)
}, { immediate: true })
watch(() => props.messages.length, () => {
  const channelId = props.channel?.id
  if (channelId && isMuseDm.value && activeSideChatId.value) window.setTimeout(() => void loadSideChats(channelId).catch(() => {}), 500)
})

const emit = defineEmits<{
  (e: 'send', payload: { content: string; mode: 'chat' | 'discuss'; attachmentIds: string[]; onFail?: () => void }): void
  (e: 'loadOlder'): void
  (e: 'toggleMute'): void
  (e: 'toggleDrawer'): void
  (e: 'toggleMobileNav'): void
  (e: 'backToList'): void
  (e: 'openAddMember'): void
  (e: 'openAddAgent'): void
  (e: 'goRoles'): void
  (e: 'openVmScreen', agentId?: number): void
  (e: 'createTaskFromMessage', msg: MessageOut): void
  (e: 'openCreateTask'): void
  (e: 'openSecret'): void
  (e: 'stopGenerating', agentId?: number): void
  (e: 'clearChannel'): void
  (e: 'deleteChannel'): void
  (e: 'chooseOption', payload: { messageId: number; option: string; widgetId?: string | null }): void
  (e: 'pinMessage', msg: MessageOut): void
  (e: 'deleteMessage', messageId: number): void
  (e: 'retryMessage', payload: { messageId: number; agentId?: number }): void
  (e: 'toast', payload: { text: string; tone: 'info' | 'success' | 'error' }): void
  (e: 'respondInteraction', payload: { id: number; action: 'approve' | 'reject' | 'continue' | 'decide'; choice_id?: string; note?: string; pin?: string }): void
  (e: 'openCloud', payload: { agentId: number; url: string }): void
}>()

const feedRef = ref<InstanceType<typeof ChatMessageFeed> | null>(null)
const composerRef = ref<InstanceType<typeof ChatComposer> | null>(null)
const lightboxUrl = ref<string | null>(null)
const videoPreview = ref<{ url: string; filename: string } | null>(null)
const searchOpen = ref(false)
const searchQuery = ref('')
const matchCursor = ref(0)
const highlightedMsgId = ref<number | null>(null)
const dragDepth = ref(0)
const isFileDragOver = ref(false)
const stageRef = ref<HTMLElement | null>(null)
const ws = useWsStore()

const channelMembers = computed(() => {
  if (!props.channel) return []
  const ids = new Set(props.channel.members.map((m) => m.agent_id))
  return props.agents.filter((a) => ids.has(a.id))
})
const onlineMemberCount = computed(() => channelMembers.value.filter((a) => !['offline', 'pending_handshake', 'auth_expired'].includes(a.status)).length)
const thinkingMembers = computed(() => channelMembers.value.filter((a) => a.status === 'working' || a.status === 'thinking'))

const searchMatches = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return []
  return props.messages.filter((m) => m.content.toLowerCase().includes(q) || m.sender_name.toLowerCase().includes(q))
})

function jumpToMessage(msgId: number) {
  highlightedMsgId.value = msgId
  feedRef.value?.jumpToMessage(msgId)
  window.setTimeout(() => { if (highlightedMsgId.value === msgId) highlightedMsgId.value = null }, 2400)
}

function stepSearch(delta: number) {
  const list = searchMatches.value
  if (!list.length) return
  matchCursor.value = (matchCursor.value + delta + list.length) % list.length
  jumpToMessage(list[matchCursor.value].id)
}

watch(searchQuery, () => {
  matchCursor.value = Math.max(0, searchMatches.value.length - 1)
  if (searchMatches.value.length) jumpToMessage(searchMatches.value[matchCursor.value].id)
})

watch(() => props.channel?.id, () => {
  searchOpen.value = false
  searchQuery.value = ''
})

function closeSearch(): void {
  searchOpen.value = false
  searchQuery.value = ''
  void nextTick(() => stageRef.value?.querySelector<HTMLTextAreaElement>('textarea')?.focus())
}

function toggleSearch(): void {
  searchOpen.value = !searchOpen.value
  if (!searchOpen.value) searchQuery.value = ''
}

defineExpose({ jumpToMessage, openLightbox: (url: string) => { videoPreview.value = null; lightboxUrl.value = url } })

function onQuote(payload: { sender: string; content: string }) {
  composerRef.value?.setQuote(payload.sender, payload.content)
}

function hasFilePayload(evt: DragEvent): boolean {
  return Array.from(evt.dataTransfer?.types ?? []).includes('Files')
}
function onDragEnter(evt: DragEvent) {
  if (!hasFilePayload(evt)) return
  evt.preventDefault(); dragDepth.value += 1; isFileDragOver.value = true
}
function onDragOver(evt: DragEvent) {
  if (!hasFilePayload(evt)) return
  evt.preventDefault(); if (evt.dataTransfer) evt.dataTransfer.dropEffect = 'copy'
}
function onDragLeave() {
  dragDepth.value = Math.max(0, dragDepth.value - 1); if (dragDepth.value === 0) isFileDragOver.value = false
}
async function onFileDrop(evt: DragEvent) {
  evt.preventDefault()
  const files = Array.from(evt.dataTransfer?.files ?? [])
  dragDepth.value = 0; isFileDragOver.value = false
  if (!files.length) return
  if (!props.channel) { emit('toast', { text: i18nText("chat.0155"), tone: 'info' }); return }
  await composerRef.value?.uploadFiles(files)
}
</script>

<template>
  <main ref="stageRef" class="relative flex-1 min-w-0 flex flex-col bg-white" @dragenter="onDragEnter" @dragover="onDragOver" @dragleave="onDragLeave" @drop="onFileDrop">
    <div v-if="isFileDragOver" class="pointer-events-none absolute inset-0 z-40 m-2 sm:m-3 rounded-2xl border-2 border-dashed border-[#18181B] bg-[#18181B]/5 backdrop-blur-[1px] flex items-center justify-center">
      <div class="px-4 py-3 rounded-xl bg-white/95 border border-[#EAEAEF] shadow-lg text-sm font-medium text-[#111113] text-center">{{ $t('chat.0156') }}</div>
    </div>
    <ChatHeader
      :channel="channel"
      :has-direct-agent="channelMembers.some((a) => a.transport === 'muse_direct')"
      :search-open="searchOpen"
      :online-member-count="onlineMemberCount"
      @toggle-mobile-nav="emit('toggleMobileNav')"
      @back-to-list="emit('backToList')"
      @toggle-search="toggleSearch"
      @open-vm-screen="emit('openVmScreen')"
      @open-add-member="emit('openAddMember')"
      @toggle-mute="emit('toggleMute')"
      @clear-channel="emit('clearChannel')"
      @delete-channel="emit('deleteChannel')"
      @toggle-drawer="emit('toggleDrawer')"
    />

    <section v-if="isMuseDm" class="flex max-h-44 min-h-14 items-stretch gap-2 overflow-x-auto border-b border-[#EAEAEF] bg-[#FAFAFA] px-3 py-2">
      <div class="flex w-24 shrink-0 flex-col justify-center border-r border-[#EAEAEF] pr-2 text-[11px] font-semibold text-[#52525B]">Muse 旁聊<span class="mt-0.5 font-normal text-[#A1A1AA]">{{ sideChats.filter((i) => !i.is_primary).length }} 个旁聊</span></div>
      <button type="button" :disabled="sideChatBusy || sideChatLoading" class="flex h-9 shrink-0 self-center items-center gap-1 rounded-md border border-[#D4D4D8] bg-white px-2.5 text-xs font-medium text-[#27272A] hover:bg-[#F4F4F5] disabled:opacity-50" @click="createSideChat"><Plus class="h-3.5 w-3.5" />新建旁聊</button>
      <div class="flex min-w-0 flex-1 items-center gap-2 overflow-x-auto">
        <button v-for="item in sideChats" :key="item.session_id" type="button" :disabled="sideChatBusy" class="min-w-36 max-w-52 shrink-0 rounded-md border px-2.5 py-1.5 text-left disabled:opacity-50" :class="activeSideChatId === item.session_id ? 'border-[#18181B] bg-white shadow-sm' : 'border-[#EAEAEF] bg-white/60 hover:bg-white'" @click="chooseSideChat(item.session_id)">
          <span class="block truncate text-xs font-medium text-[#18181B]">{{ item.is_primary ? '主聊天（固定）' : item.title }}</span>
          <span class="mt-0.5 block truncate text-[10px] text-[#71717A]">{{ item.snippet || '暂无消息' }}</span>
          <span class="mt-0.5 block truncate text-[9px] text-[#A1A1AA]">{{ item.updated_at_ms ? new Date(item.updated_at_ms).toLocaleString() : '' }}</span>
        </button>
        <span v-if="!sideChats.length && !sideChatLoading" class="text-xs text-[#71717A]">创建一个旁聊开始聊天</span>
      </div>
    </section>

    <div v-if="ws.reconnecting" class="flex items-center justify-center gap-2 border-b border-[#FDE68A] bg-[#FEF3C7] px-3 py-1 text-[11px] text-[#92400E]">
      {{ $t('chat.0248') }}
      <button type="button" class="font-semibold underline underline-offset-2" @click="ws.reconnectNow()">{{ $t('chat.0249') }}</button>
    </div>

    <ChatSearchBar v-if="searchOpen" v-model="searchQuery" :total="searchMatches.length" :cursor="matchCursor" @step="stepSearch" @close="closeSearch" />

    <ChatMessageFeed
      ref="feedRef"
      :messages="displayMessages"
      :channel="channel"
      :agents="agents"
      :tasks="tasks"
      :interactions="interactions"
      :owner-name="ownerName"
      :has-more-messages="hasMoreMessages"
      :loading-older="loadingOlder"
      :loading-messages="loadingMessages"
      :highlighted-msg-id="highlightedMsgId"
      @load-older="emit('loadOlder')"
      @open-add-agent="emit('openAddAgent')"
      @open-add-member="emit('openAddMember')"
      @open-vm-screen="emit('openVmScreen', $event)"
      @go-roles="emit('goRoles')"
      @retry-message="emit('retryMessage', $event)"
      @choose-option="emit('chooseOption', $event)"
      @pin-message="emit('pinMessage', $event)"
      @delete-message="emit('deleteMessage', $event)"
      @create-task-from-message="emit('createTaskFromMessage', $event)"
      @respond-interaction="emit('respondInteraction', $event)"
      @open-cloud="emit('openCloud', $event)"
      @quote="onQuote"
      @preview-image="lightboxUrl = $event"
      @preview-video="videoPreview = $event; lightboxUrl = null"
    />
    <LiveProgressBar :channel-id="channel?.id ?? null" :thinking-members="thinkingMembers" :messages="messages" @open-vm-screen="emit('openVmScreen', $event)" @stop-generating="emit('stopGenerating', $event)" />

    <ChatComposer
      ref="composerRef"
      :channel="channel"
      :channel-members="channelMembers"
      :messages="messages"
      @send="onSend"
      @open-create-task="emit('openCreateTask')"
      @open-secret="emit('openSecret')"
      @stop-generating="emit('stopGenerating')"
      @clear-channel="emit('clearChannel')"
      @toggle-mute="emit('toggleMute')"
      @toast="emit('toast', $event)"
    />

    <MediaLightboxModal :image-url="lightboxUrl" :video="videoPreview" @close="lightboxUrl = null; videoPreview = null" />
  </main>
</template>
