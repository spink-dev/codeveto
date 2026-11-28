<?php

declare(strict_types=1);

namespace App\Support;

use ArrayIterator;
use Countable;
use IteratorAggregate;
use JsonSerializable;
use Traversable;

/**
 * A small immutable collection.
 *
 * @template TKey of array-key
 * @template TValue
 * @implements IteratorAggregate<TKey, TValue>
 */
final class Collection implements Countable, IteratorAggregate, JsonSerializable
{
    /** @param array<TKey, TValue> $items */
    public function __construct(private readonly array $items = [])
    {
    }

    /**
     * @template T
     * @param iterable<T> $items
     * @return self<array-key, T>
     */
    public static function from(iterable $items): self
    {
        return new self(is_array($items) ? $items : iterator_to_array($items));
    }

    /**
     * @template R
     * @param callable(TValue, TKey): R $callback
     * @return self<TKey, R>
     */
    public function map(callable $callback): self
    {
        $keys = array_keys($this->items);

        return new self(array_combine($keys, array_map($callback, $this->items, $keys)));
    }

    /** @param callable(TValue, TKey): bool $callback */
    public function filter(callable $callback): self
    {
        return new self(array_filter($this->items, $callback, ARRAY_FILTER_USE_BOTH));
    }

    public function first(mixed $default = null): mixed
    {
        foreach ($this->items as $item) {
            return $item;
        }

        return $default;
    }

    /** @return self<int, string> */
    public function slugs(): self
    {
        return $this->map(static fn (mixed $v): string => trim(
            (string) preg_replace('/[^\pL\pN]+/u', '-', mb_strtolower((string) $v)),
            '-'
        ));
    }

    /**
     * Dump the items and keep chaining (like Laravel's Collection::dump()).
     */
    public function dump(): self
    {
        dump($this->items);

        return $this;
    }

    /**
     * Dump the items and stop.
     */
    public function dd(): never
    {
        dd($this->items);
    }

    public function toDebugString(): string
    {
        return print_r($this->items, true);
    }

    /**
     * Read a JSON file if it exists; a missing or broken file is an empty collection.
     */
    public static function fromJsonFile(string $path): self
    {
        if (!is_readable($path)) {
            return new self();
        }
        $raw = file_get_contents($path);
        if ($raw === false) {
            return new self();
        }
        $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);

        return new self(is_array($data) ? $data : []);
    }

    public function extractTo(array &$target): void
    {
        foreach ($this->items as $key => $value) {
            $target[$key] = $value;
        }
    }

    public function count(): int
    {
        return count($this->items);
    }

    public function getIterator(): Traversable
    {
        return new ArrayIterator($this->items);
    }

    public function jsonSerialize(): array
    {
        return $this->items;
    }

    /** @return array<TKey, TValue> */
    public function all(): array
    {
        return $this->items;
    }
}
