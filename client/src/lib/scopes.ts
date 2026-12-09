import type { TFunction } from 'i18next';

/** The Passkeys row's value on Account: "None" rather than "0 passkeys", which read as a count to fix. */
export function passkeyRowValue(count: number, t: TFunction<'settings'>): string {
  return count === 0 ? t('accountSections.passkeyNone') : t('accountSections.passkeyCount', { count });
}

/** The API's resource areas in the order the token UI lists them (service/apitoken.go). */
const AREAS = ['entries', 'weight', 'todos', 'foods', 'notes', 'plan', 'links', 'settings'] as const;
const AI = 'ai:estimate';

/**
 * A token's scopes in plain language for the token list: "Full access",
 * "Full access except AI photo estimates", or the areas it reaches
 * ("Food entries, Weight (view only), AI photo estimates"). A `:write` scope
 * implies its `:read`, so an area with write reads as plain access and one
 * with read alone as view only. Unknown scopes are listed as they are.
 */
export function scopeSummary(scopes: string[], t: TFunction<'settings'>): string {
  const has = new Set(scopes);
  const allWrite = AREAS.every((a) => has.has(`${a}:write`));
  if (allWrite) return has.has(AI) ? t('apiTokens.scopeSummary.full') : t('apiTokens.scopeSummary.allExceptAi');
  const parts: string[] = [];
  for (const a of AREAS) {
    const area = t(`apiTokens.scopeSummary.areas.${a}`);
    if (has.has(`${a}:write`)) parts.push(area);
    else if (has.has(`${a}:read`)) parts.push(t('apiTokens.scopeSummary.viewOnly', { area }));
  }
  if (has.has(AI)) parts.push(t('apiTokens.scopeSummary.areas.ai'));
  const known = new Set<string>([AI, ...AREAS.flatMap((a) => [`${a}:read`, `${a}:write`])]);
  for (const s of scopes) if (!known.has(s)) parts.push(s);
  return parts.join(', ');
}
