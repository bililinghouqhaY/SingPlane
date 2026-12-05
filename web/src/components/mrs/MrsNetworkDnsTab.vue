<script setup lang="ts">
import { computed } from 'vue'
import { Globe2, Network, Plus, Trash2 } from 'lucide-vue-next'
import type { MRSBasicConfig, MRSDnsConfig, MRSDnsPolicy, MRSHostEntry } from '../../types'

const props = defineProps<{
  mode: 'global' | 'user'
  basic?: MRSBasicConfig
  dns?: MRSDnsConfig
  extraFakeIpFilter?: string[]
  extraNameserverPolicy?: MRSDnsPolicy[]
  extraHosts?: MRSHostEntry[]
}>()
const emit = defineEmits<{
  'update:basic': [value: MRSBasicConfig]
  'update:dns': [value: MRSDnsConfig]
  'update:extraFakeIpFilter': [value: string[]]
  'update:extraNameserverPolicy': [value: MRSDnsPolicy[]]
  'update:extraHosts': [value: MRSHostEntry[]]
}>()
const switches = { ipv6: 'IPv6', allow_lan: '允许局域网访问', unified_delay: '统一延迟', tcp_concurrent: '并发 TCP 连接' } as const
const baseLogLevels = ['info', 'warning', 'error', 'debug', 'silent'] as const
const baseCacheAlgorithms = ['arc', 'lru'] as const
const dnsSwitches = [
  { key: 'enable', label: '启用 DNS' },
  { key: 'ipv6', label: 'IPv6 解析' },
] as const
const optionalDnsSwitches = [
  { key: 'respect_rules', label: 'DNS 遵循分流规则 (respect-rules)' },
  { key: 'prefer_h3', label: '优先 HTTP/3 (prefer-h3)' },
  { key: 'use_hosts', label: '启用 Hosts (use-hosts)' },
  { key: 'use_system_hosts', label: '启用系统 Hosts (use-system-hosts)' },
  { key: 'rebind', label: 'DNS Rebind 检查 (rebind)' },
] as const
const nameLists = { default_nameserver: '引导 DNS', proxy_server_nameserver: '节点域名 DNS', nameserver: '常规 DNS', direct_nameserver: '直连域名 DNS' } as const
const logLevels = computed(() => {
  const current = props.basic?.log_level?.trim()
  return current && !(baseLogLevels as readonly string[]).includes(current) ? [...baseLogLevels, current] : baseLogLevels
})
const cacheAlgorithms = computed(() => {
  const current = props.dns?.cache_algorithm?.trim()
  return current && !(baseCacheAlgorithms as readonly string[]).includes(current) ? [...baseCacheAlgorithms, current] : baseCacheAlgorithms
})
const policies = computed(() => (props.mode === 'user' ? props.extraNameserverPolicy : props.dns?.nameserver_policy) ?? [])
const hosts = computed(() => (props.mode === 'user' ? props.extraHosts : props.dns?.hosts) ?? [])
const filters = computed(() => (props.mode === 'user' ? props.extraFakeIpFilter : props.dns?.fake_ip_filter) ?? [])
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

function optionalFlag(event: Event) {
  const value = input(event)
  return value === '' ? undefined : value === 'true'
}

function lines(event: Event) {
  const values = input(event).split(/\r?\n/)
  return event.type === 'change' ? values.map(value => value.trim()).filter(Boolean) : values
}
function updateBasic(patch: Partial<MRSBasicConfig>) {
  if (props.mode === 'global' && props.basic) emit('update:basic', { ...props.basic, ...patch })
}
function updateDns(patch: Partial<MRSDnsConfig>) {
  if (props.mode === 'global' && props.dns) emit('update:dns', { ...props.dns, ...patch })
}
function setFilters(event: Event) {
  if (props.mode === 'user') emit('update:extraFakeIpFilter', lines(event))
  else updateDns({ fake_ip_filter: lines(event) })
}
function setPolicies(value: MRSDnsPolicy[]) {
  if (props.mode === 'user') emit('update:extraNameserverPolicy', value)
  else updateDns({ nameserver_policy: value })
}
function editPolicy(i: number, patch: Partial<MRSDnsPolicy>) {
  setPolicies(policies.value.map((row, j) => i === j ? { ...row, ...patch } : row))
}
function setHosts(value: MRSHostEntry[]) {
  if (props.mode === 'user') emit('update:extraHosts', value)
  else updateDns({ hosts: value })
}
function editHost(i: number, patch: Partial<MRSHostEntry>) {
  setHosts(hosts.value.map((row, j) => i === j ? { ...row, ...patch } : row))
}
</script>

<template>
  <div class="network">
    <section v-if="mode === 'global' && basic" class="glass panel">
      <header class="card-head"><h3 class="card-title"><Network :size="17" />网络设置</h3></header>
      <div class="fields">
        <label>混合端口<input type="number" min="1" max="65535" :value="basic.mixed_port" @input="updateBasic({ mixed_port: Number(input($event)) })"></label>
        <label>日志级别<select :value="basic.log_level ?? ''" @change="updateBasic({ log_level: input($event) })">
          <option value="">默认</option>
          <option v-for="level in logLevels" :key="level" :value="level">{{ level }}</option></select></label>
        <div class="toggles span">
          <label v-for="(label, key) in switches" :key="key" class="check-row"><input type="checkbox" :checked="basic[key]" @change="updateBasic({ [key]: checked($event) })">{{ label }}</label>
        </div>
        <label>GeoIP MMDB 地址<input type="url" :value="basic.geox_mmdb" @input="updateBasic({ geox_mmdb: input($event) })"></label>
        <label>GeoSite 地址<input type="url" :value="basic.geox_geosite" @input="updateBasic({ geox_geosite: input($event) })"></label>
      </div>
      <fieldset><legend>NTP 校时</legend>
        <div class="fields"><label class="check-row span"><input type="checkbox" :checked="basic.ntp_enable" @change="updateBasic({ ntp_enable: checked($event) })">启用 NTP</label>
          <label>服务器<input :value="basic.ntp_server" @input="updateBasic({ ntp_server: input($event) })"></label>
          <label>端口<input type="number" min="1" max="65535" :value="basic.ntp_port" @input="updateBasic({ ntp_port: Number(input($event)) })"></label>
          <label>同步间隔（分钟）<input type="number" min="1" :value="basic.ntp_interval" @input="updateBasic({ ntp_interval: Number(input($event)) })"></label>
        </div>
      </fieldset>
      <fieldset><legend>配置持久化</legend>
        <div class="toggles"><label class="check-row"><input type="checkbox" :checked="basic.store_selected" @change="updateBasic({ store_selected: checked($event) })">保存策略组选择</label>
          <label class="check-row"><input type="checkbox" :checked="basic.store_fake_ip" @change="updateBasic({ store_fake_ip: checked($event) })">保存 Fake-IP 映射</label></div>
      </fieldset>
      <fieldset><legend>流量嗅探</legend>
        <div class="fields"><label class="check-row span"><input type="checkbox" :checked="basic.sniffer_enable" @change="updateBasic({ sniffer_enable: checked($event) })">启用嗅探</label>
          <label class="span">跳过的域名（每行一项）<textarea rows="3" :value="basic.sniffer_skip_domains?.join('\n')" @input="updateBasic({ sniffer_skip_domains: lines($event) })" @change="updateBasic({ sniffer_skip_domains: lines($event) })" /></label></div>
      </fieldset>
    </section>

    <section v-if="mode === 'user' || dns" class="glass panel">
      <header class="card-head"><h3 class="card-title"><Globe2 :size="17" />{{ mode === 'global' ? 'DNS 设置' : '用户专属 DNS' }}</h3></header>
      <div v-if="mode === 'global' && dns" class="fields">
        <div class="toggles span">
          <label v-for="item in dnsSwitches" :key="item.key" class="check-row">
            <input type="checkbox" :checked="Boolean(dns[item.key])" @change="updateDns({ [item.key]: checked($event) })">{{ item.label }}
          </label>
        </div>
        <label v-for="item in optionalDnsSwitches" :key="item.key">{{ item.label }}
          <select :value="String(dns[item.key] ?? '')" @change="updateDns({ [item.key]: optionalFlag($event) })">
            <option value="">客户端默认</option><option value="true">启用</option><option value="false">禁用</option>
          </select>
        </label>
        <label>监听地址<input :value="dns.listen" @input="updateDns({ listen: input($event) })"></label>
        <label>增强模式<select :value="dns.enhanced_mode" @change="updateDns({ enhanced_mode: input($event) as MRSDnsConfig['enhanced_mode'] })">
          <option v-for="value in new Set(['fake-ip','redir-host', ...(dns.enhanced_mode ? [dns.enhanced_mode] : [])])" :key="value">{{ value }}</option></select></label>
        <label>缓存算法 (cache-algorithm)<select :value="dns.cache_algorithm ?? ''" @change="updateDns({ cache_algorithm: input($event) })">
          <option value="">默认</option>
          <option v-for="algo in cacheAlgorithms" :key="algo" :value="algo">{{ algo }}</option></select></label>
        <label>IPv4 Fake-IP 网段<input :value="dns.fake_ip_range" @input="updateDns({ fake_ip_range: input($event) })"></label>
        <label>IPv6 Fake-IP 网段<input :value="dns.fake_ip_range6" @input="updateDns({ fake_ip_range6: input($event) })"></label>
        <label>Fake-IP 过滤模式<select :value="dns.fake_ip_filter_mode" @change="updateDns({ fake_ip_filter_mode: input($event) as MRSDnsConfig['fake_ip_filter_mode'] })">
          <option v-for="value in new Set(['rule','blacklist','whitelist', ...(dns.fake_ip_filter_mode ? [dns.fake_ip_filter_mode] : [])])" :key="value">{{ value }}</option></select></label>
        <label v-for="(label, key) in nameLists" :key="key">{{ label }}（每行一项）
          <textarea class="mono" rows="3" spellcheck="false" :value="dns[key]?.join('\n')" @input="updateDns({ [key]: lines($event) })" @change="updateDns({ [key]: lines($event) })" /></label>
      </div>
      <fieldset><legend>Fake-IP 过滤列表</legend>
        <label>域名或规则（每行一项）<textarea class="mono" rows="4" spellcheck="false" :value="filters.join('\n')" @input="setFilters" @change="setFilters" /></label>
      </fieldset>
      <fieldset><legend>域名解析策略</legend>
        <div v-for="(policy, i) in policies" :key="i" class="pair">
          <label>域名匹配<input :value="policy.key" placeholder="+.example.net" @input="editPolicy(i, { key: input($event) })"></label>
          <label>DNS 服务器（每行一项）<textarea rows="2" class="mono" spellcheck="false" :value="policy.servers?.join('\n')" @input="editPolicy(i, { servers: lines($event) })" @change="editPolicy(i, { servers: lines($event) })" /></label>
          <button type="button" class="icon danger-text" aria-label="删除解析策略" @click="setPolicies(policies.filter((_, j) => j !== i))"><Trash2 /></button>
        </div>
        <button type="button" class="btn mini" @click="setPolicies([...policies, { key: '', servers: [] }])"><Plus :size="15" />添加解析策略</button>
      </fieldset>
      <fieldset><legend>Hosts 映射</legend>
        <div v-for="(host, i) in hosts" :key="i" class="pair">
          <label>域名<input :value="host.domain" @input="editHost(i, { domain: input($event) })"></label>
          <label>地址<input :value="host.value" @input="editHost(i, { value: input($event) })"></label>
          <button type="button" class="icon danger-text" aria-label="删除 Hosts 映射" @click="setHosts(hosts.filter((_, j) => j !== i))"><Trash2 /></button>
        </div>
        <button type="button" class="btn mini" @click="setHosts([...hosts, { domain: '', value: '' }])"><Plus :size="15" />添加 Hosts 映射</button>
      </fieldset>
    </section>
  </div>
</template>

<style scoped>
.network { display: grid; grid-template-columns: minmax(0, 1fr); min-width: 0; gap: 14px; }
.panel { min-width: 0; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr)); gap: 12px; min-width: 0; }
.span { grid-column: 1 / -1; }
fieldset { border: 0; border-top: 1px solid var(--line); padding: 10px 0 0; margin: 20px 0 0; min-width: 0; }
legend { padding-right: 10px; font-size: 13px; font-weight: 650; color: var(--ink); }
.toggles { display: flex; flex-wrap: wrap; gap: 10px 18px; }
.pair { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) auto; align-items: start; gap: 10px; padding: 12px; margin-bottom: 10px; border: 1px solid var(--line); background: var(--card); border-radius: 12px; }
.pair button { margin-top: 19px; }
@media (max-width: 600px) {
  .pair { grid-template-columns: minmax(0, 1fr) auto; }
  .pair label { grid-column: 1; }
  .pair button { grid-column: 2; grid-row: 1; }
}
</style>
