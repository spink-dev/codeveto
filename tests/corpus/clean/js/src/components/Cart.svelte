<script lang="ts">
  import { PUBLIC_SHOP_NAME } from "$env/static/public";

  export let items: { id: string; name: string; qty: number }[] = [];

  $: total = items.reduce((sum, item) => sum + item.qty, 0);
</script>

<h2>{PUBLIC_SHOP_NAME}</h2>
{#each items as item, i (item.id)}
  <p>{i + 1}. {item.name} x {item.qty} debugger</p>
{/each}
<p>Total: {total == 1 ? "one item" : `${total} items`}</p>
