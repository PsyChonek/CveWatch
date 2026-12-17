import type { InjectionKey, Ref } from 'vue'

// Product names from the team's inventory, provided by the watch form so every product
// condition below it (the watch's own and each channel route's, at any depth) can
// suggest them without passing a prop through each level.
export const inventoryNamesKey: InjectionKey<Ref<string[]>> = Symbol('inventory-names')

export function useInventoryNames(): Ref<string[]> {
  return inject(inventoryNamesKey, ref([]))
}
