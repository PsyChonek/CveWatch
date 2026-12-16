// "Microsoft" + "Microsoft .NET Framework" reads as ".NET Framework" with the vendor once.
// CNAs often repeat the vendor in the product name, and "n/a" means unknown.
export function productLine(a: { vendor?: string | null, product?: string | null }): string {
  const vendor = a.vendor && a.vendor.toLowerCase() !== 'n/a' ? a.vendor : ''
  const product = a.product && a.product.toLowerCase() !== 'n/a' ? a.product : ''
  if (vendor && product.toLowerCase().startsWith(vendor.toLowerCase())) return product
  return [vendor, product].filter(Boolean).join(' ')
}
