import type { ExtensionAPI } from '@earendil-works/pi-coding-agent'
import osm from '../../pi'
import fixture from './fixture'

/** One module root lets fault injection reach the same Vault class as the real adapter. */
export default function faultFixture(pi: ExtensionAPI) {
  fixture(pi)
  osm(pi)
}
