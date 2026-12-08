import { describe, expect, it } from 'vitest'

import type { Ace, SecurityDescriptor } from '../../api/types'
import { buildSddl } from './sddl'

function ace(over: Partial<Ace>): Ace {
  return {
    trustee: 'BA',
    kind: 'allow',
    mask: 0x001f01ff,
    flags: 0,
    inherited: false,
    preset: 'full',
    raw_rights: 'FA',
    understood: true,
    raw: 'A;;FA;;;BA',
    type: 'A',
    rights: [],
    applies_to: 'this_only',
    ...over,
  }
}

const original = { owner: 'BA', group: 'BA' } as SecurityDescriptor

describe('buildSddl', () => {
  it('writes an understood entry from its row', () => {
    expect(buildSddl(original, [ace({ flags: 3 })], false)).toBe('O:BAG:BAD:(A;OICI;FA;;;BA)')
  })

  it('writes an entry that was not understood back as the text it arrived as', () => {
    // An object deny, read as kind "deny" with a partial mask. Rebuilt from
    // the row it would be (D;;0x000f0000;;;WD): another entry altogether.
    const objectDeny = ace({
      trustee: 'WD',
      kind: 'deny',
      mask: 0x000f0000,
      preset: null,
      understood: false,
      raw: 'OD;CI;CCDCXX;bf967aba-0de6-11d0-a285-00aa003049e2;;WD',
      type: 'OD',
    })
    const conditional = ace({
      trustee: 'AU',
      understood: false,
      preset: null,
      raw: 'XA;;FR;;;AU;(@User.Title == "x")',
      type: 'XA',
    })

    expect(buildSddl(original, [ace({}), objectDeny, conditional], true)).toBe(
      'O:BAG:BAD:P(A;;FA;;;BA)' +
        '(OD;CI;CCDCXX;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)' +
        '(XA;;FR;;;AU;(@User.Title == "x"))',
    )
  })

  it('still leaves inherited entries to the server', () => {
    const inherited = ace({ inherited: true, understood: false, raw: 'OA;ID;FA;;;WD' })
    expect(buildSddl(original, [inherited], false)).toBe('O:BAG:BAD:')
  })
})
