/**
 * Rendering the edited entries back to SDDL.
 *
 * Done in the browser rather than on the server because the server's job is to
 * apply a descriptor, not to reconstruct one from a UI's notion of rows.
 * Inherited entries are left out: they belong to the parent and the server
 * re-applies them, and writing them back as explicit entries is how an
 * inheritance chain turns into frozen copies that stop tracking their parent.
 *
 * In a module of its own so that it can be tested without rendering anything.
 */

import type { Ace, SecurityDescriptor } from '../../api/types'

/**
 * The SDDL right strings for the five named levels.
 *
 * Kept in step with `samfscon.srv.acl.PRESETS` — the server re-parses whatever
 * arrives, so a disagreement here shows up as a permission that is not the one
 * that was chosen rather than as an error.
 */
export const PRESET_LETTERS: Record<string, string> = {
  full: 'FA',
  modify: '0x001301bf',
  read_execute: '0x001200a9',
  read: 'FR',
  write: 'FW',
}

export function buildSddl(
  original: SecurityDescriptor | undefined,
  aces: Ace[],
  protectedDacl: boolean,
): string {
  const parts: string[] = []
  if (original?.owner) parts.push(`O:${original.owner}`)
  if (original?.group) parts.push(`G:${original.group}`)

  let dacl = 'D:'
  if (protectedDacl) dacl += 'P'
  for (const ace of aces) {
    if (ace.inherited) continue
    // An entry the parser did not fully understand goes back as the text it
    // arrived as. This used to rebuild every row as a plain A or D with a mask
    // made of the rights that were recognised — so saving a change to one row
    // turned an object deny on another into an allow, dropped GUIDs and
    // conditions, and narrowed any mask spelled with letters this side does
    // not know. Nobody had touched those rows.
    if (!ace.understood && ace.raw) {
      dacl += `(${ace.raw})`
      continue
    }
    const letter = ace.kind === 'deny' ? 'D' : 'A'
    const rights = ace.preset
      ? PRESET_LETTERS[ace.preset]
      : `0x${ace.mask.toString(16).padStart(8, '0')}`
    dacl += `(${letter};${flagLetters(ace.flags)};${rights};;;${ace.trustee})`
  }
  parts.push(dacl)
  return parts.join('')
}

export function flagLetters(flags: number): string {
  let out = ''
  if (flags & 0x01) out += 'OI'
  if (flags & 0x02) out += 'CI'
  if (flags & 0x04) out += 'NP'
  if (flags & 0x08) out += 'IO'
  // 0x10 (inherited) is never written: it is the server's statement about
  // where an entry came from, not ours to claim.
  return out
}
