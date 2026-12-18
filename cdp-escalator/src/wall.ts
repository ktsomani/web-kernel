/**
 * Bot-wall check for a *rendered* DOM, mirroring drum-frontier's
 * `crawl::classify` rules so both sides of the pipeline agree:
 *
 * - strong markers (challenge-only tokens) always count;
 * - wall wording and titles count when the page has < 1,500 chars of text;
 * - widgets and scripts (a reCAPTCHA div, Cloudflare's bot-detection
 *   script) also sit on ordinary pages, so they count only < 250 chars.
 *
 * A page that becomes a challenge only after its JavaScript runs is
 * recorded as POST_JS_BLOCKED. Nothing here tries to get past it.
 */

export const TINY_TEXT_CHARS = 250;
export const WALL_TEXT_CHARS = 1_500;

const STRONG: ReadonlyArray<[string, string]> = [
  ["_cf_chl_opt", "Cloudflare challenge (_cf_chl_opt)"],
  ["cf-browser-verification", "Cloudflare browser verification"],
  ["captcha-delivery.com", "DataDome CAPTCHA"],
  ["px-captcha", "PerimeterX CAPTCHA"],
];

const WIDGETS: ReadonlyArray<[string, string]> = [
  ["/cdn-cgi/challenge-platform/", "Cloudflare challenge platform script"],
  ["challenges.cloudflare.com/turnstile", "Cloudflare Turnstile"],
  ["g-recaptcha", "reCAPTCHA widget"],
  ["hcaptcha.com", "hCaptcha widget"],
  ["_incapsula_resource", "Imperva/Incapsula"],
  ["awswaf", "AWS WAF challenge"],
];

const PHRASES: ReadonlyArray<[string, string]> = [
  ["verify you are human", '"verify you are human"'],
  ["are you a robot", '"are you a robot"'],
  ["unusual traffic from your computer", '"unusual traffic"'],
  ["enable javascript and cookies to continue", '"enable JavaScript and cookies"'],
];

const TITLES = ["just a moment", "attention required", "access denied", "security check", "are you a robot", "captcha"];

export interface WallVerdict {
  blocked: boolean;
  reasons: string[];
}

/** `html` is the rendered document, `title` its title, `textChars` the visible text length. */
export function checkWall(html: string, title: string, textChars: number): WallVerdict {
  const lower = html.toLowerCase();
  const reasons: string[] = [];
  for (const [needle, why] of STRONG) if (lower.includes(needle)) reasons.push(why);
  if (textChars < TINY_TEXT_CHARS) {
    for (const [needle, why] of WIDGETS) if (lower.includes(needle)) reasons.push(why);
  }
  if (textChars < WALL_TEXT_CHARS) {
    for (const [needle, why] of PHRASES) if (lower.includes(needle)) reasons.push(why);
    const t = title.toLowerCase();
    if (TITLES.some((w) => t.includes(w))) reasons.push("bot-wall page title");
  }
  return { blocked: reasons.length > 0, reasons };
}
