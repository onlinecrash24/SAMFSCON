/**
 * What the sign-in form does with a realm the server named for itself.
 *
 * The probe is unauthenticated and unsigned, and the realm decides which KDC
 * the password-derived ticket request is sent to. So a realm the installation
 * does not already name is never used on the server's word alone — and never
 * typed into the field on the administrator's behalf, which is what an earlier
 * version did: a field that arrives filled in is confirmed by anybody who
 * presses Enter. It is *offered*: shown, with a button, and taking it is
 * something somebody did.
 *
 * In a module of its own so that it can be tested without rendering the form.
 */

import type { ServerProbe } from '../api/types'

export interface RealmOffer {
  /** The realm the server reported. */
  realm: string
  /**
   * The field already holds a realm, and it is not this one. Either the
   * administrator typed another, or a remembered one no longer matches what
   * the server says — which is worth saying in different words.
   */
  differs: boolean
}

/**
 * The offer to show, or null when there is nothing to offer: no answer, no
 * realm in it, a realm the installation has settled, or one already in the
 * field.
 */
export function realmOffer(probe: ServerProbe | null, typed: string): RealmOffer | null {
  if (!probe || probe.realm_settled || !probe.realm) return null
  const reported = probe.realm.trim().toUpperCase()
  const current = typed.trim().toUpperCase()
  if (!reported || current === reported) return null
  return { realm: reported, differs: current !== '' }
}
