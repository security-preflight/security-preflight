export function buildWhere(q: Record<string, string[]>): string {
  return Object.keys(q).length ? 'active = 1' : '1 = 1'
}
