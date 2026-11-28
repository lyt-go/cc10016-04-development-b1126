/**
 * 栖息地调查的纯前端领域规则：水源距离解析、阈值核定和复查优先级。
 *
 * 后端 app/services/habitat_impact.py 是唯一事实来源；这里保留同构实现，
 * 供工作台在提交前做即时预校验（尤其是“缺测不能当 0 米”）和展示推算结果。
 */

export type ThresholdRegime = '常规' | '雨季'

export type ThresholdPolicy = {
  id: number
  regime: ThresholdRegime | string
  threshold_m: number
  effective_from: string
  active: boolean
  label?: string
}

export type ImpactResult = {
  distanceM: number | null
  missing: boolean
  thresholdM: number
  regime: string
  impacted: boolean | null
  result: '超出保护阈值' | '未超保护阈值' | '缺测待核'
  scope: string
}

const MISSING_TOKENS = new Set([
  '', '-', '—', '--', '?', '？', '无', '未测', '未测量', '缺测', '缺失', '不详',
  '未知', '待测', '待核', 'n/a', 'na', 'null', 'none',
])

/** 解析水源距离为米；缺测返回 null，绝不返回 0。 */
export function parseDistance(value: unknown): number | null {
  if (value === null || value === undefined || typeof value === 'boolean') return null
  if (typeof value === 'number') return Number.isFinite(value) && value >= 0 ? value : null
  const text = String(value).trim()
  if (MISSING_TOKENS.has(text.toLowerCase())) return null
  const unitMatch = text.match(/(\d+(?:\.\d+)?)\s*(公里|千米|km|米|m|厘米|cm)/i)
  if (unitMatch) {
    let number = Number(unitMatch[1])
    const unit = unitMatch[2].toLowerCase()
    if (unit === '公里' || unit === '千米' || unit === 'km') number *= 1000
    else if (unit === '厘米' || unit === 'cm') number /= 100
    return number >= 0 ? number : null
  }
  if (/^\d+(?:\.\d+)?$/.test(text)) return Number(text)
  return null
}

export function formatMetric(value: number | null): string {
  if (value === null) return '缺测'
  return Number.isInteger(value) ? String(value) : String(value)
}

/** 按当前阈值核定一条调查的水源距离影响。 */
export function determineImpact(distance: unknown, policy: ThresholdPolicy): ImpactResult {
  const distanceM = parseDistance(distance)
  const thresholdM = Number(policy.threshold_m)
  if (distanceM === null) {
    return {
      distanceM: null,
      missing: true,
      thresholdM,
      regime: String(policy.regime),
      impacted: null,
      result: '缺测待核',
      scope: `水源距离缺测，按 ${formatMetric(thresholdM)} 米${policy.regime}阈值待核（不得按 0 米处理）`,
    }
  }
  const impacted = distanceM <= thresholdM
  return {
    distanceM,
    missing: false,
    thresholdM,
    regime: String(policy.regime),
    impacted,
    result: impacted ? '超出保护阈值' : '未超保护阈值',
    scope: `距水源 ${formatMetric(distanceM)} 米，${impacted ? '未达' : '满足'} ${formatMetric(thresholdM)} 米${policy.regime}保护阈值`,
  }
}

export type DisturbanceLevel = '强' | '中' | '弱' | '未知'

export function parseDisturbance(value: unknown): DisturbanceLevel {
  const text = String(value ?? '').trim()
  if (!text) return '未知'
  if (/(极强|严重|强烈|强|高|重度)/.test(text)) return '强'
  if (/(中度|中等|一般|中)/.test(text)) return '中'
  if (/(轻微|弱|低|无|较少)/.test(text)) return '弱'
  return '未知'
}

/** 复查派工优先级：距离进入阈值 + 人为干扰共同决定。 */
export function recheckPriority(level: DisturbanceLevel, impacted: boolean): '高' | '中' | '低' {
  if (impacted) return level === '强' ? '高' : level === '中' ? '中' : '低'
  return level === '强' ? '中' : '低'
}

export function activePolicy(policies: ThresholdPolicy[]): ThresholdPolicy | null {
  if (!policies.length) return null
  const actives = policies.filter((item) => item.active)
  const pool = actives.length ? actives : policies
  return [...pool].sort((a, b) => b.effective_from.localeCompare(a.effective_from))[0]
}

/**
 * 在途评估是否需要按新阈值重新判定：判定的阈值版本与当前启用策略不一致时为 true。
 * 已签发回执不走这里，回执冻结签发时快照。
 */
export function needsRedetermination(
  determination: { policy_id?: number; threshold_m?: number } | null,
  policy: ThresholdPolicy | null,
): boolean {
  if (!determination || !policy) return true
  return Number(determination.policy_id) !== Number(policy.id)
    || Number(determination.threshold_m) !== Number(policy.threshold_m)
}

export function coverageScope(
  zone: string,
  coverage: string[] | null | undefined,
  expanded: string[] | null | undefined,
  expandedConfirmed: boolean,
): { coverage: string[]; confirmed: string[]; pending: string[] } {
  const base = coverage?.length ? [...coverage] : [zone]
  const expansion = expanded?.length ? [...expanded] : []
  const all = [...new Set([...base, ...expansion])]
  return {
    coverage: all,
    confirmed: expandedConfirmed ? all : base,
    pending: expandedConfirmed ? [] : expansion,
  }
}
