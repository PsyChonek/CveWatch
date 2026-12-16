// Sort state for a server-sorted table: clicking the active column flips the
// direction, clicking another column sorts it in its natural first direction.
export function useTableSort<T extends string>(initial: T, initialDir: 'asc' | 'desc' = 'desc', ascFirst: readonly T[] = []) {
  const sort = ref(initial) as Ref<T>
  const dir = ref<'asc' | 'desc'>(initialDir)
  function toggle(column: string) {
    if (column === sort.value) {
      dir.value = dir.value === 'asc' ? 'desc' : 'asc'
      return
    }
    sort.value = column as T
    dir.value = ascFirst.includes(column as T) ? 'asc' : 'desc'
  }
  return { sort, dir, toggle }
}
