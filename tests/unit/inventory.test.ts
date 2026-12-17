import { describe, expect, it } from 'vitest'
import type { InventoryItem } from '../../shared/catalog'
import type { WatchRule } from '../../shared/types'
import { watchesCovering } from '../../server/utils/inventory-coverage'

const exchange: InventoryItem = { id: 'i1', kind: 'product', key: 'product:microsoft|exchange server', vendor: 'Microsoft', product: 'Exchange Server', ecosystem: null, versions: ['15.2.1544'], note: null }
const lodash: InventoryItem = { id: 'i2', kind: 'package', key: 'npm:lodash', vendor: '', product: 'lodash', ecosystem: 'npm', versions: [], note: null }
const watch = (id: string, rules: WatchRule[], enabled = true) => ({ id, name: id, enabled, rules })

describe('watchesCovering', () => {
  it('asks the matcher, so keyword and broader product rules count', () => {
    const watches = [
      watch('keyword', [{ type: 'keyword', value: 'exchange' }]),
      watch('product', [{ type: 'product', vendor: 'microsoft', product: 'exchange server', versions: ['15.1.0'] }]),
      watch('narrower', [{ type: 'product', product: 'exchange server 2019' }]),
      watch('other vendor', [{ type: 'product', vendor: 'apache', product: 'exchange server' }]),
      watch('paused', [{ type: 'product', product: 'Exchange Server' }], false),
    ]
    expect(watchesCovering(exchange, watches).map(w => w.id)).toEqual(['keyword', 'product', 'paused'])
  })

  it('matches packages by ecosystem and name', () => {
    const watches = [
      watch('npm', [{ type: 'package', ecosystem: 'npm', name: 'lodash' }]),
      watch('pip', [{ type: 'package', ecosystem: 'pip', name: 'lodash' }]),
      watch('keyword', [{ type: 'keyword', value: 'lodash' }]),
    ]
    expect(watchesCovering(lodash, watches).map(w => w.id)).toEqual(['npm', 'keyword'])
  })
})
