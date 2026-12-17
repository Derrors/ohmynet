import type { DeviceDTO } from "./traffic-types";

/**
 * RFC 5952 / Go netip.ParseAddr().Unmap().String() 兼容的前端 IP 规范化工具：
 * - IPv4 拒绝前导零并校验每段 0..255（与 Go netip.ParseAddr 行为严格一致）
 * - IPv6 去除可选方括号/zone、解包 IPv4-mapped (::ffff:a.b.c.d -> a.b.c.d)、
 *   小写化并压缩最长连续全零段（长度 >= 2），保证与 Go 端规范化结果严格一致。
 * 非法输入返回 trim 后的原串，避免渲染异常。
 */
export function normalizeIP(raw: string): string {
  let s = (raw || "").trim();
  if (!s) return "";

  // 去掉可选方括号（如 [2001:db8::1]）
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1).trim();
  }
  // 去掉可能存在的 zone id（如 2001:db8::1%eth0 或 fe80::/10 链路本地地址携带的 %eth0）
  const pct = s.indexOf("%");
  if (pct !== -1) {
    s = s.slice(0, pct);
  }

  const ipv4 = parseIPv4(s);
  if (ipv4) {
    return ipv4.join(".");
  }

  const ipv6 = parseIPv6(s);
  if (ipv6) {
    // 解包 IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if (
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0xffff
    ) {
      const b0 = (ipv6[6] >> 8) & 0xff;
      const b1 = ipv6[6] & 0xff;
      const b2 = (ipv6[7] >> 8) & 0xff;
      const b3 = ipv6[7] & 0xff;
      return `${b0}.${b1}.${b2}.${b3}`;
    }
    return formatCanonicalIPv6(ipv6);
  }

  return s.toLowerCase();
}

export function isValidIP(raw: string): boolean {
  let s = (raw || "").trim();
  if (!s || s.includes("%")) return false;
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1).trim();
  }
  return parseIPv4(s) !== null || parseIPv6(s) !== null;
}

function parseIPv4(s: string): [number, number, number, number] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIPv6(s: string): number[] | null {
  if (!s.includes(":")) return null;

  // 处理尾部嵌 IPv4 的写法（例如 ::ffff:192.168.1.1 或 2001:db8::192.0.2.1）
  let working = s.toLowerCase();
  let embeddedV4: [number, number] | null = null;
  const lastColon = working.lastIndexOf(":");
  const tail = working.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIPv4(tail);
    if (!v4) return null;
    embeddedV4 = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    working = working.slice(0, lastColon);
    if (working.endsWith(":")) {
      // 例如前导 "::" 后直接紧跟内嵌 IPv4（如 192.168.1.1），截掉尾段后 working 变为 ":"
      working = `${working}:`;
    }
  }

  const targetGroups = embeddedV4 ? 6 : 8;
  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (seg: string): number[] | null => {
    if (seg === "") return [];
    const tokens = seg.split(":");
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = targetGroups - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(working);
    if (!all || all.length !== targetGroups) return null;
    groups = all;
  }

  if (embeddedV4) {
    groups.push(embeddedV4[0], embeddedV4[1]);
  }
  return groups.length === 8 ? groups : null;
}

function formatCanonicalIPv6(groups: number[]): string {
  // 查找最长连续 0 段（RFC 5952：长度必须 >= 2，平局选最靠左）
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }

  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${left}::${right}`;
}

/** 根据受管设备清单构建 规范化IP -> DeviceDTO 映射表（同时纳入手动 ips 与 discovered_ips，手动优先；同一 IP 冲突时保留首个设备并输出警告）。 */
export function buildDeviceIPMap(
  devices: readonly DeviceDTO[] | undefined,
): Map<string, DeviceDTO> {
  const map = new Map<string, DeviceDTO>();
  if (!devices) return map;
  // 第一遍：手动维护 ips 具有最高优先级
  for (const dev of devices) {
    for (const ip of dev.ips || []) {
      const norm = normalizeIP(ip);
      if (!norm) continue;
      const existing = map.get(norm);
      if (existing && existing.id !== dev.id) {
        console.warn(
          `[ohmynet] duplicate device IP ${norm}: keeping "${existing.name}" (${existing.id}), ignoring "${dev.name}" (${dev.id})`,
        );
        continue;
      }
      map.set(norm, dev);
    }
  }
  // 第二遍：自动发现 discovered_ips（不覆盖任何手动 ips）
  for (const dev of devices) {
    for (const dip of dev.discovered_ips || []) {
      const norm = normalizeIP(dip.ip);
      if (!norm || map.has(norm)) continue;
      map.set(norm, dev);
    }
  }
  return map;
}

/** 按规范化后的 IP 查找设备，支持 IPv6 压缩/非压缩与 IPv4-mapped 等价匹配。 */
export function resolveDeviceByIP(
  ip: string | undefined | null,
  ipMap: ReadonlyMap<string, DeviceDTO>,
): DeviceDTO | undefined {
  if (!ip) return undefined;
  const norm = normalizeIP(ip);
  if (!norm) return undefined;
  return ipMap.get(norm);
}

/** 格式化设备展示名称：有受管设备名返回设备名，否则返回原始 IP。 */
export function getDeviceDisplayName(
  ip: string,
  ipMap: ReadonlyMap<string, DeviceDTO>,
): { name: string; ip: string; device?: DeviceDTO } {
  const device = resolveDeviceByIP(ip, ipMap);
  return {
    name: device ? device.name : ip,
    ip,
    device,
  };
}

/** 搜索过滤：同时匹配设备名、原始 IP、规范化 IP 与 MAC。 */
export function matchesDeviceSearch(
  sourceIP: string,
  query: string,
  ipMap: ReadonlyMap<string, DeviceDTO>,
): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;

  if (sourceIP.toLowerCase().includes(q)) return true;
  const normIP = normalizeIP(sourceIP);
  if (normIP && normIP.includes(q)) return true;

  // 若用户输入了等价 IPv6 写法，规范化后对比
  if (isValidIP(q)) {
    const normQuery = normalizeIP(q);
    if (normQuery && normIP === normQuery) return true;
  }

  const dev = resolveDeviceByIP(sourceIP, ipMap);
  if (!dev) return false;
  if (dev.name.toLowerCase().includes(q)) return true;
  if (dev.mac && dev.mac.toLowerCase().includes(q)) return true;
  if (dev.hostname && dev.hostname.toLowerCase().includes(q)) return true;
  if (dev.vendor && dev.vendor.toLowerCase().includes(q)) return true;
  if (dev.notes && dev.notes.toLowerCase().includes(q)) return true;
  return false;
}
