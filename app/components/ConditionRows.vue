<script setup lang="ts">
import { conditionFields, conditionMatches, conditionProblem, fieldSpecs, isConditionGroup, maxConditionDepth, maxConditionEntries, opsFor } from '~~/shared/conditions'
import type { Condition, ConditionField, ConditionGroup, ConditionMatch, ConditionNode, ConditionOp, ConditionValue, FieldSpec } from '~~/shared/conditions'

// Rows of the condition engine: field, comparison, value, plus groups with their own
// all / any / none and rows of their own (this component again, one level deeper). Which
// comparisons and which value input a field gets comes from `fieldSpecs`, the same table
// the server checks against, so a field added there shows up here once it has labels in
// the locale files. `match` is how this list combines; the top list shows its select only
// when the parent binds it, a group always does.
const model = defineModel<ConditionNode[]>({ required: true })
const match = defineModel<ConditionMatch>('match')
const props = withDefaults(defineProps<{
  label: string
  // Text in front of the match select of the top list ("Send when").
  matchLabel?: string
  // 1 for the top list; groups can be added while it is below maxConditionDepth.
  depth?: number
  // The fields this place allows. Default: all of them.
  fields?: readonly ConditionField[]
}>(), { depth: 1, matchLabel: undefined, fields: () => conditionFields })
const { t } = useI18n()
const id = useId()
// Product names from the team's inventory, offered on product conditions.
const inventoryNames = useInventoryNames()

// EPSS is stored as a probability but people think in percent.
const scale: Partial<Record<ConditionField, number>> = { epss: 100 }

const fieldOptions = computed(() => props.fields.map(f => ({ label: t(`condition.field.${f}`), value: f })))
const matchItems = computed(() => conditionMatches.map(m => ({ label: t(`condition.match.${m}`), value: m })))
const canGroup = computed(() => props.depth < maxConditionDepth)
const showMatch = computed(() => match.value !== undefined && model.value.length > 0)

function specOf(field: ConditionField): FieldSpec {
  return fieldSpecs[field]
}

// Boolean fields read "is yes", so "is not" would only repeat it.
function opChoices(field: ConditionField): ConditionOp[] {
  const spec = specOf(field)
  return opsFor(spec).filter(op => spec.type !== 'boolean' || op === 'eq')
}

function opItems(field: ConditionField) {
  return opChoices(field).map(op => ({ label: t(`condition.op.${op}`), value: op }))
}

function enumItems(field: ConditionField) {
  const spec = specOf(field)
  if (spec.type !== 'enum') return []
  return spec.values.map(v => ({ label: field === 'kind' ? t(`alertKind.${v}`) : t(`condition.value.${field}.${v}`), value: v }))
}

const boolItems = computed(() => [{ label: t('condition.yes'), value: true }, { label: t('condition.no'), value: false }])

function defaultValue(field: ConditionField): ConditionValue {
  switch (field) {
    case 'severity': return 'high'
    case 'cvss': return 7
    case 'epss': return 0.1
    case 'kev': return true
    case 'product': return ''
    default: {
      const spec = specOf(field)
      return spec.type === 'enum' ? spec.values[0]! : ''
    }
  }
}

function defaultCondition(field: ConditionField): Condition {
  const spec = specOf(field)
  // "Severity at least high" is the usual question, not "severity is high".
  const op = spec.type === 'enum' && spec.ordered ? 'gte' : opChoices(field)[0]!
  return { field, op, value: defaultValue(field) }
}

function replace(index: number, next: ConditionNode) {
  model.value = model.value.map((c, i) => (i === index ? next : c))
}

function leafAt(index: number): Condition {
  return model.value[index] as Condition
}

function setField(index: number, field: ConditionField) {
  replace(index, defaultCondition(field))
}

// Changing the comparison keeps the value where it still makes sense: a list for "is one of", one value otherwise.
function setOp(index: number, op: ConditionOp) {
  const c = leafAt(index)
  if (op === 'present' || op === 'missing') return replace(index, { field: c.field, op })
  const listOp = op === 'in' || op === 'notIn'
  const current = c.value
  let value: ConditionValue
  if (listOp) value = Array.isArray(current) ? current : (typeof current === 'string' && current ? [current] : [])
  else value = Array.isArray(current) ? (current[0] ?? defaultValue(c.field)) : (current ?? defaultValue(c.field))
  replace(index, { field: c.field, op, value })
}

function setValue(index: number, value: ConditionValue | undefined) {
  const c = leafAt(index)
  replace(index, { field: c.field, op: c.op, ...(value === undefined ? {} : { value }) })
}

function numberText(c: Condition): string {
  if (typeof c.value !== 'number') return ''
  const factor = scale[c.field] ?? 1
  // Rounded so 0.07 * 100 does not show as 7.000000000000001.
  return String(Math.round(c.value * factor * 1000) / 1000)
}

function setNumber(index: number, raw: string | number) {
  const c = leafAt(index)
  const text = String(raw).trim()
  const parsed = Number(text)
  const factor = scale[c.field] ?? 1
  setValue(index, text === '' || Number.isNaN(parsed) ? undefined : Math.round((parsed / factor) * 1e6) / 1e6)
}

function numberRange(field: ConditionField) {
  const spec = specOf(field)
  const factor = scale[field] ?? 1
  return spec.type === 'number' ? { min: spec.min * factor, max: spec.max * factor, step: field === 'cvss' ? 0.1 : 1 } : { min: 0, max: 0, step: 1 }
}

function add() {
  if (model.value.length >= maxConditionEntries) return
  model.value = [...model.value, defaultCondition(props.fields[0] ?? 'severity')]
}

// A new group starts as "any" with one row, the usual reason to make one ("KEV or ...").
function addGroup() {
  if (model.value.length >= maxConditionEntries || !canGroup.value) return
  model.value = [...model.value, { match: 'any', conditions: [defaultCondition(props.fields[0] ?? 'severity')] }]
}

function remove(index: number) {
  model.value = model.value.filter((_, i) => i !== index)
}

function setGroupMatch(index: number, value: ConditionMatch) {
  const group = model.value[index] as ConditionGroup
  replace(index, { ...group, match: value })
}

function setGroupConditions(index: number, conditions: ConditionNode[]) {
  const group = model.value[index] as ConditionGroup
  replace(index, { ...group, conditions })
}

const incomplete = (c: Condition) => conditionProblem(c) !== null
const placeholder = (field: ConditionField) => t(field === 'text' ? 'condition.textPlaceholder' : 'condition.productPlaceholder')
</script>

<template>
  <div>
    <UFormField
      v-if="showMatch"
      :label="props.matchLabel ?? t('condition.matchLabel')"
      :name="`${id}-match`"
      class="mb-3 max-w-sm"
    >
      <USelect
        :model-value="match"
        :items="matchItems"
        class="w-full"
        @update:model-value="(v: ConditionMatch) => { match = v }"
      />
    </UFormField>
    <ul
      v-if="model.length"
      class="space-y-3"
      :aria-label="props.label"
    >
      <template
        v-for="(node, index) in model"
        :key="index"
      >
        <li
          v-if="isConditionGroup(node)"
          class="rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-muted) p-3"
        >
          <div class="mb-3 grid grid-cols-[1fr_auto] items-start gap-2 sm:grid-cols-[22rem_1fr_auto]">
            <USelect
              :model-value="node.match"
              :items="matchItems"
              class="w-full"
              :aria-label="t('condition.groupMatchLabel')"
              @update:model-value="(v: ConditionMatch) => setGroupMatch(index, v)"
            />
            <span class="hidden sm:block" />
            <UButton
              color="neutral"
              variant="ghost"
              icon="i-lucide-x"
              :aria-label="t('condition.removeGroup')"
              @click="remove(index)"
            />
          </div>
          <ConditionRows
            :model-value="node.conditions"
            :label="t('condition.groupLabel')"
            :depth="props.depth + 1"
            :fields="props.fields"
            @update:model-value="(v: ConditionNode[]) => setGroupConditions(index, v)"
          />
        </li>
        <li
          v-else
          class="grid grid-cols-[1fr_auto] items-start gap-2 max-sm:border-b max-sm:border-(--ui-border) max-sm:pb-3 max-sm:last:border-b-0 max-sm:last:pb-0 sm:grid-cols-[12rem_10rem_1fr_auto]"
        >
          <USelect
            :model-value="node.field"
            :items="fieldOptions"
            class="w-full"
            :aria-label="t('condition.fieldLabel')"
            @update:model-value="(v: ConditionField) => setField(index, v)"
          />
          <USelect
            :model-value="node.op"
            :items="opItems(node.field)"
            class="col-span-2 w-full sm:col-span-1"
            :aria-label="t('condition.opLabel')"
            @update:model-value="(v: ConditionOp) => setOp(index, v)"
          />
          <div
            class="col-span-2 min-w-0 sm:col-span-1"
            :class="{ 'max-sm:hidden': node.op === 'present' || node.op === 'missing' }"
          >
            <template v-if="node.op === 'present' || node.op === 'missing'" />
            <USelect
              v-else-if="specOf(node.field).type === 'enum' && (node.op === 'in' || node.op === 'notIn')"
              :model-value="Array.isArray(node.value) ? node.value : []"
              :items="enumItems(node.field)"
              multiple
              class="w-full"
              :aria-label="t('condition.valueLabel')"
              @update:model-value="(v: string[]) => setValue(index, v)"
            />
            <USelect
              v-else-if="specOf(node.field).type === 'enum'"
              :model-value="typeof node.value === 'string' ? node.value : undefined"
              :items="enumItems(node.field)"
              class="w-full"
              :aria-label="t('condition.valueLabel')"
              @update:model-value="(v: string) => setValue(index, v)"
            />
            <USelect
              v-else-if="specOf(node.field).type === 'boolean'"
              :model-value="typeof node.value === 'boolean' ? node.value : undefined"
              :items="boolItems"
              class="w-full"
              :aria-label="t('condition.valueLabel')"
              @update:model-value="(v: boolean) => setValue(index, v)"
            />
            <UInput
              v-else-if="specOf(node.field).type === 'number'"
              type="number"
              inputmode="decimal"
              :model-value="numberText(node)"
              :min="numberRange(node.field).min"
              :max="numberRange(node.field).max"
              :step="numberRange(node.field).step"
              class="w-full"
              :aria-label="t('condition.valueLabel')"
              @update:model-value="(v: string | number) => setNumber(index, v)"
            />
            <UInput
              v-else
              :model-value="typeof node.value === 'string' ? node.value : ''"
              maxlength="100"
              class="w-full"
              :list="node.field === 'product' && inventoryNames.length ? `${id}-inventory` : undefined"
              :aria-label="t('condition.valueLabel')"
              :placeholder="placeholder(node.field)"
              @update:model-value="(v: string | number) => setValue(index, String(v))"
            />
            <p
              v-if="incomplete(node)"
              class="mt-1 text-sm text-(--ui-text-muted)"
            >
              {{ t('route.incomplete') }}
            </p>
          </div>
          <UButton
            class="col-start-2 row-start-1 sm:col-start-auto sm:row-start-auto"
            color="neutral"
            variant="ghost"
            icon="i-lucide-x"
            :aria-label="t('route.removeCondition')"
            @click="remove(index)"
          />
        </li>
      </template>
    </ul>
    <div
      v-if="model.length < maxConditionEntries"
      class="flex flex-wrap gap-2"
      :class="model.length ? 'mt-3' : ''"
    >
      <UButton
        size="sm"
        color="neutral"
        variant="outline"
        @click="add"
      >
        {{ t('route.addCondition') }}
      </UButton>
      <UButton
        v-if="canGroup"
        size="sm"
        color="neutral"
        variant="outline"
        @click="addGroup"
      >
        {{ t('condition.addGroup') }}
      </UButton>
    </div>
    <datalist
      v-if="inventoryNames.length"
      :id="`${id}-inventory`"
    >
      <option
        v-for="n in inventoryNames"
        :key="n"
        :value="n"
      />
    </datalist>
  </div>
</template>
