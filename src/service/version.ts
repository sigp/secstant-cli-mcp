function compareIdentifier(left: string, right: string): number {
  const a = /^\d+$/.test(left) ? BigInt(left) : null;
  const b = /^\d+$/.test(right) ? BigInt(right) : null;
  if (a !== null && b !== null) return a < b ? -1 : a > b ? 1 : 0;
  if (a !== null) return -1;
  if (b !== null) return 1;
  return left < right ? -1 : left > right ? 1 : 0;
}

export function compareVersions(left: string, right: string): number {
  const [leftCore, ...leftRest] = left.split("-");
  const [rightCore, ...rightRest] = right.split("-");
  const a = leftCore.split(".");
  const b = rightCore.split(".");
  for (let i = 0; i < 3; i++) {
    const order = compareIdentifier(a[i], b[i]);
    if (order) return order;
  }
  if (!leftRest.length || !rightRest.length) return rightRest.length - leftRest.length;
  const leftSuffix = leftRest.join("-").split(".");
  const rightSuffix = rightRest.join("-").split(".");
  for (let i = 0; i < Math.min(leftSuffix.length, rightSuffix.length); i++) {
    const order = compareIdentifier(leftSuffix[i], rightSuffix[i]);
    if (order) return order;
  }
  return leftSuffix.length - rightSuffix.length;
}
