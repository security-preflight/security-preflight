// Real singulars and plurals in messages: "1 finding", "3 findings", never "finding(s)".
export function plural(n: number, one: string, many: string = one + 's'): string {
  return `${n} ${n === 1 ? one : many}`;
}
