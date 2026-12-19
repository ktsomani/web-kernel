/**
 * Confine a Chromium render to one host at one pre-checked address.
 *
 * Chromium resolves names itself and loads whatever a page asks for, so a
 * server that renders visitor-chosen URLs must not let it roam: page
 * scripts could reach `127.0.0.1` or `169.254.169.254`. With these flags
 * the pinned host resolves only to `ip`, every other name fails to
 * resolve, and every request not for the pinned host (other hosts, IP
 * literals, loopback) is sent to a proxy that refuses connections.
 */
export const DEAD_PROXY = "http://127.0.0.1:9";

export function pinnedChromiumArgs(host: string, ip: string): string[] {
  const h = host.replace(/^\[|\]$/g, "");
  if (!h || /[\s,;]/.test(h)) throw new Error(`--pin-host: bad host ${JSON.stringify(host)}`);
  if (!/^[0-9a-fA-F:.]+$/.test(ip)) throw new Error(`--pin-host: bad address ${JSON.stringify(ip)}`);
  const target = ip.includes(":") ? `[${ip}]` : ip;
  return [
    `--host-resolver-rules=MAP ${h} ${target}, MAP * ~NOTFOUND`,
    `--proxy-server=${DEAD_PROXY}`,
    // `<-loopback>` removes Chromium's implicit loopback bypass.
    `--proxy-bypass-list=<-loopback>;${h}`,
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
  ];
}

/** Parse `host=ip`. */
export function parsePin(v: string): { host: string; ip: string } {
  const at = v.lastIndexOf("=");
  if (at <= 0) throw new Error("--pin-host needs host=ip");
  const pin = { host: v.slice(0, at), ip: v.slice(at + 1) };
  pinnedChromiumArgs(pin.host, pin.ip); // validate
  return pin;
}
