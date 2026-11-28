<script setup lang="ts">
import { computed, ref } from "vue";

const props = withDefaults(defineProps<{ start?: number; step?: number }>(), {
  start: 0,
  step: 1,
});
const emit = defineEmits<{ change: [value: number] }>();

const count = ref(props.start);
const label = computed(() => (count.value === 1 ? "1 item" : `${count.value} items`));

function bump(direction: 1 | -1): void {
  count.value = Math.max(0, count.value + direction * props.step);
  emit("change", count.value);
}
</script>

<template>
  <div class="counter">
    <button type="button" :disabled="count === 0" @click="bump(-1)">−</button>
    <output>{{ label }}</output>
    <button type="button" @click="bump(1)">+</button>
  </div>
</template>

<style scoped>
.counter {
  display: inline-flex;
  gap: 0.5rem;
}
</style>
