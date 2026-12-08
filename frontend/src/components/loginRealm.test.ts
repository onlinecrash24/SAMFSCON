import { describe, expect, it } from 'vitest'

import type { ServerProbe } from '../api/types'
import { realmOffer } from './loginRealm'

function probe(over: Partial<ServerProbe>): ServerProbe {
  return {
    host: 'fs2.example.lan',
    reachable: true,
    mode: 'ad_member',
    decided: true,
    realm: 'EXAMPLE.LAN',
    workgroup: 'EXAMPLE',
    netbios_name: 'FS2',
    server_fqdn: 'fs2.example.lan',
    os_version: null,
    comment: null,
    is_domain_controller: false,
    notes: [],
    allow_standalone: false,
    realm_settled: false,
    ...over,
  }
}

describe('realmOffer', () => {
  it('offers an unsettled realm and leaves the field alone', () => {
    // The field is empty and stays empty: the offer is something to take.
    expect(realmOffer(probe({}), '')).toEqual({ realm: 'EXAMPLE.LAN', differs: false })
  })

  it('offers nothing once the realm has been taken or typed', () => {
    expect(realmOffer(probe({}), 'EXAMPLE.LAN')).toBeNull()
    expect(realmOffer(probe({}), ' example.lan ')).toBeNull()
  })

  it('says so when the field holds a different realm', () => {
    // A remembered server whose answer has changed, or an attacker's answer
    // beside what the administrator knows to be right.
    expect(realmOffer(probe({ realm: 'ATTACKER.EXAMPLE' }), 'EXAMPLE.LAN')).toEqual({
      realm: 'ATTACKER.EXAMPLE',
      differs: true,
    })
  })

  it('offers nothing for a realm the installation has settled', () => {
    expect(realmOffer(probe({ realm_settled: true }), '')).toBeNull()
  })

  it('offers nothing without an answer or without a realm in it', () => {
    expect(realmOffer(null, '')).toBeNull()
    expect(realmOffer(probe({ realm: null }), '')).toBeNull()
  })
})
