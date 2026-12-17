import { describe, expect, it } from 'vitest'
import { catalogSlugs, inventoryRule, jsonLd, packageKey, ruleCoversItem, slugPart } from '../../shared/catalog'

describe('catalog slugs', () => {
  it('turns names into plain lower-case words joined by hyphens', () => {
    expect(slugPart('Microsoft Exchange Server 2019')).toBe('microsoft-exchange-server-2019')
    expect(slugPart('  Žluťoučký kůň (CC on IEM) ')).toBe('zlutoucky-kun-cc-on-iem')
    expect(slugPart('C++')).toBe('c')
    expect(slugPart('日本語')).toBe('')
    expect(slugPart('a'.repeat(80))).toHaveLength(60)
  })

  it('does not repeat the vendor in the product part', () => {
    expect(catalogSlugs('Microsoft', 'Microsoft Exchange Server')).toEqual({ slug: 'microsoft-exchange-server', vendorSlug: 'microsoft' })
    expect(catalogSlugs('Microsoft', 'Windows Server 2025')).toEqual({ slug: 'microsoft-windows-server-2025', vendorSlug: 'microsoft' })
    expect(catalogSlugs('keycloak', 'keycloak')).toEqual({ slug: 'keycloak', vendorSlug: 'keycloak' })
    expect(catalogSlugs('', 'nginx')).toEqual({ slug: 'nginx', vendorSlug: '' })
    expect(catalogSlugs('', '日本語')).toEqual({ slug: 'product', vendorSlug: '' })
  })
})

describe('inventory rules', () => {
  const product = { kind: 'product' as const, vendor: 'Microsoft', product: 'Exchange Server', ecosystem: null, versions: [] }
  const pkg = { kind: 'package' as const, vendor: '', product: 'lodash', ecosystem: 'npm' as const, versions: ['4.17.20'] }

  it('suggests a product or package rule with the versions in use', () => {
    expect(inventoryRule(product)).toEqual({ type: 'product', vendor: 'Microsoft', product: 'Exchange Server' })
    expect(inventoryRule({ ...product, vendor: '' })).toEqual({ type: 'product', product: 'Exchange Server' })
    expect(inventoryRule(pkg)).toEqual({ type: 'package', ecosystem: 'npm', name: 'lodash', versions: ['4.17.20'] })
  })

  it('knows when a rule already stands for an item, versions aside', () => {
    expect(ruleCoversItem({ type: 'product', vendor: 'microsoft', product: 'exchange  server' }, product)).toBe(true)
    expect(ruleCoversItem({ type: 'product', product: 'Exchange Server' }, product)).toBe(false)
    expect(ruleCoversItem({ type: 'keyword', value: 'exchange server' }, product)).toBe(false)
    expect(ruleCoversItem({ type: 'package', ecosystem: 'npm', name: 'Lodash' }, pkg)).toBe(true)
    expect(ruleCoversItem({ type: 'package', ecosystem: 'pip', name: 'lodash' }, pkg)).toBe(false)
    expect(packageKey('npm', ' Lodash ')).toBe('npm:lodash')
  })
})

describe('jsonLd', () => {
  it('keeps third-party names from closing the script element', () => {
    const out = jsonLd({ name: '</script><script>alert(1)</script>' })
    expect(out).not.toContain('</script>')
    expect(JSON.parse(out)).toEqual({ name: '</script><script>alert(1)</script>' })
  })
})
