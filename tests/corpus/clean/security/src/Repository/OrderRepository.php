<?php

declare(strict_types=1);

namespace Shop\Repository;

use PDO;

/**
 * Orders, read and written with prepared statements only.
 *
 * Never build SQL like "SELECT * FROM orders WHERE id = $id"; bind it.
 */
final class OrderRepository
{
    private const TABLE = 'orders';

    public function __construct(private PDO $db, private \wpdb $wpdb)
    {
    }

    public function find(int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM ' . self::TABLE . ' WHERE id = :id');
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    public function recent(int $limit): array
    {
        $sql = $this->wpdb->prepare(
            "SELECT ID, post_title FROM {$this->wpdb->posts} WHERE post_status = %s LIMIT %d",
            'publish',
            $limit
        );

        return $this->wpdb->get_results($sql);
    }

    public function count(): int
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM orders')->fetchColumn();
    }

    public function byIds(array $ids): array
    {
        $ids = array_map('intval', $ids);
        $sql = 'SELECT * FROM orders WHERE id = ' . (int) ($ids[0] ?? 0);

        return $this->db->query($sql)->fetchAll();
    }

    public function export(string $dir): string
    {
        $target = escapeshellarg($dir . '/orders.csv');
        exec('pg_dump --table=orders > ' . $target);

        return file_get_contents($dir . '/orders.csv');
    }

    public function decodeCart(string $json): array
    {
        $prefs = unserialize($json, ['allowed_classes' => false]);

        return is_array($prefs) ? $prefs : json_decode($json, true);
    }

    public function fetchRemote(string $url): string
    {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        return (string) curl_exec($ch);
    }

    public function token(): string
    {
        return bin2hex(random_bytes(16));
    }

    public function etag(string $body): string
    {
        return md5($body);
    }
}
