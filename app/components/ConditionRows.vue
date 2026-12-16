<script setup lang="ts">
import { conditionFields, conditionProblem, fieldSpecs, opsFor } from '~~/shared/conditions'
import type { Condition, ConditionField, ConditionOp, ConditionValue, FieldSpec } from '~~/shared/conditions'

// Rows of the condition engine: field, comparison, value. Which comparisons and which
// value input a field gets comes from `fieldSpecs`, the same table the server checks
// against, so a field added there shows up here once it has labels in the locale files.
const model = defineModel<Condition[]>({ required: true })
const props = defineProps<{ label: string }>()
const { t } = useI18n()

const maxConditions = 20
// EPSS is stored as a probability but people think in percent.
const scale: Partial<Record<ConditionField, number>> = { epss: 100 }

const fieldOptions = computed(() => conditionFields.map(f => ({ label: t(`condition.field.${f}`), value: f })))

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

function replace(index: number, next: Condition) {
  model.value = model.value.map((c, i) => (i === index ? next : c))
}

function setField(index: number, field: ConditionField) {
  replace(index, defaultCondition(field))
}

// Changing the comparison keeps the value where it still makes sense: a list for "is one of", one value otherwise.
function setOp(index: number, op: ConditionOp) {
  const c = model.value[index]!
  if (op === 'present' || op === 'missing') return replace(index, { field: c.field, op })
  const listOp = op === 'in' || op === 'notIn'
  const current = c.value
  let value: ConditionValue
  if (listOp) value = Array.isArray(current) ? current : (typeof current === 'string' && current ? [current] : [])
  else value = Array.isArray(current) ? (current[0] ?? defaultValue(c.field)) : (current ?? defaultValue(c.field))
  replace(index, { field: c.field, op, value })
}

function setValue(index: number, value: ConditionValue | undefined) {
  const c = model.value[index]!
  replace(index, { field: c.field, op: c.op, ...(value === undefined ? {} : { value }) })
}

function numberText(c: Condition): string {
  if (typeof c.value !== 'number') return ''
  const factor = scale[c.field] ?? 1
  // Rounded so 0.07 * 100 does not show as 7.000000000000001.
  return String(Math.round(c.value * factor * 1000) / 1000)
}

function setNumber(index: number, raw: string | number) {
  const c = model.value[index]!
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
  if (model.value.length >= maxConditions) return
  model.value = [...model.value, defaultCondition('severity')]
}

function remove(index: number) {
  model.value = model.value.filter((_, i) => i !== index)
}

const incomplete = (c: Condition) => conditionProblem(c) !== null
</script>

<template>
  <div>
    <ul
      v-if="model.length"
      class="space-y-3"
      :aria-label="props.label"
    >
      <li
        v-for="(c, index) in model"
        :key="index"
        class="grid grid-cols-[1fr_auto] items-start gap-2 max-sm:border-b max-sm:border-(--ui-border) max-sm:pb-3 max-sm:last:border-b-0 max-sm:last:pb-0 sm:grid-cols-[12rem_10rem_1fr_auto]"
      >
        <USelect
          :model-value="c.field"
          :items="fieldOptions"
          class="w-full"
          :aria-label="t('condition.fieldLabel')"
          @update:model-value="(v: ConditionField) => setField(index, v)"
        />
        <USelect
          :model-value="c.op"
          :items="opItems(c.field)"
          class="col-span-2 w-full sm:col-span-1"
          :aria-label="t('condition.opLabel')"
          @update:model-value="(v: ConditionOp) => setOp(index, v)"
        />
        <div
          class="col-span-2 min-w-0 sm:col-span-1"
          :class="{ 'max-sm:hidden': c.op === 'present' || c.op === 'missing' }"
        >
          <template v-if="c.op === 'present' || c.op === 'missing'" />
          <USelect
            v-else-if="specOf(c.field).type === 'enum' && (c.op === 'in' || c.op === 'notIn')"
            :model-value="Array.isArray(c.value) ? c.value : []"
            :items="enumItems(c.field)"
            multiple
            class="w-full"
            :aria-label="t('condition.valueLabel')"
            @update:model-value="(v: string[]) => setValue(index, v)"
          />
          <USelect
            v-else-if="specOf(c.field).type === 'enum'"
            :model-value="typeof c.value === 'string' ? c.value : undefined"
            :items="enumItems(c.field)"
            class="w-full"
            :aria-label="t('condition.valueLabel')"
            @update:model-value="(v: string) => setValue(index, v)"
          />
          <USelect
            v-else-if="specOf(c.field).type === 'boolean'"
            :model-value="typeof c.value === 'boolean' ? c.value : undefined"
            :items="boolItems"
            class="w-full"
            :aria-label="t('condition.valueLabel')"
            @update:model-value="(v: boolean) => setValue(index, v)"
          />
          <UInput
            v-else-if="specOf(c.field).type === 'number'"
            type="number"
            inputmode="decimal"
            :model-value="numberText(c)"
            :min="numberRange(c.field).min"
            :max="numberRange(c.field).max"
            :step="numberRange(c.field).step"
            class="w-full"
            :aria-label="t('condition.valueLabel')"
            @update:model-value="(v: string | number) => setNumber(index, v)"
          />
          <UInput
            v-else
            :model-value="typeof c.value === 'string' ? c.value : ''"
            maxlength="100"
            class="w-full"
            :aria-label="t('condition.valueLabel')"
            :placeholder="t('condition.productPlaceholder')"
            @update:model-value="(v: string | number) => setValue(index, String(v))"
          />
          <p
            v-if="incomplete(c)"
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
    </ul>
    <UButton
      v-if="model.length < maxConditions"
      :class="model.length ? 'mt-3' : ''"
      size="sm"
      color="neutral"
      variant="outline"
      @click="add"
    >
      {{ t('route.addCondition') }}
    </UButton>
  </div>
</template>
