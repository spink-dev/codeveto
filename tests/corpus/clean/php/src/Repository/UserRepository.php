<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\User;
use PDO;
use PDOException;
use Psr\Log\LoggerInterface;
use RuntimeException;

/**
 * Users stored in MySQL through PDO.
 *
 * The old code used mysql_query() and mysql_fetch_assoc(); both were removed
 * in PHP 7, so everything here goes through prepared statements.
 *
 * @see https://www.php.net/manual/en/book.pdo.php
 */
final class UserRepository
{
    private const COLUMNS = 'id, email, display_name, created_at, last_login_at';

    public function __construct(
        private readonly PDO $pdo,
        private readonly LoggerInterface $logger,
    ) {
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    }

    public function find(int $id): ?User
    {
        $stmt = $this->pdo->prepare('SELECT ' . self::COLUMNS . ' FROM users WHERE id = :id');
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByEmail(string $email): ?User
    {
        $stmt = $this->pdo->prepare(
            'SELECT ' . self::COLUMNS . ' FROM users WHERE email = :email LIMIT 1'
        );
        $stmt->execute(['email' => mb_strtolower(trim($email))]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    /**
     * @param array{query?: string, page?: int, per_page?: int} $filters
     * @return list<User>
     */
    public function search(array $filters): array
    {
        $perPage = max(1, min(100, (int) ($filters['per_page'] ?? 20)));
        $page = max(1, (int) ($filters['page'] ?? 1));
        $sql = 'SELECT ' . self::COLUMNS . ' FROM users';
        $params = [];

        if (($filters['query'] ?? '') !== '') {
            $sql .= ' WHERE email LIKE :q OR display_name LIKE :q';
            $params['q'] = '%' . addcslashes($filters['query'], '%_\\') . '%';
        }

        $sql .= ' ORDER BY created_at DESC LIMIT :limit OFFSET :offset';
        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $name => $value) {
            $stmt->bindValue($name, $value);
        }
        $stmt->bindValue('limit', $perPage, PDO::PARAM_INT);
        $stmt->bindValue('offset', ($page - 1) * $perPage, PDO::PARAM_INT);
        $stmt->execute();

        return array_map(fn (array $row): User => $this->hydrate($row), $stmt->fetchAll(PDO::FETCH_ASSOC));
    }

    public function save(User $user): void
    {
        try {
            $this->pdo->beginTransaction();
            $stmt = $this->pdo->prepare(
                'INSERT INTO users (id, email, display_name, created_at)
                 VALUES (:id, :email, :name, :created)
                 ON DUPLICATE KEY UPDATE email = VALUES(email), display_name = VALUES(display_name)'
            );
            $stmt->execute([
                'id' => $user->id,
                'email' => $user->email,
                'name' => $user->displayName,
                'created' => $user->createdAt->format('Y-m-d H:i:s'),
            ]);
            $this->pdo->commit();
        } catch (PDOException $e) {
            $this->pdo->rollBack();
            $this->logger->error('Saving user failed', [
                'user' => $user->id,
                'error' => $e->getMessage(),
                'state' => print_r($e->errorInfo, true),
            ]);

            throw new RuntimeException('Could not save the user.', 0, $e);
        }
    }

    public function touchLogin(int $id): void
    {
        $stmt = $this->pdo->prepare('UPDATE users SET last_login_at = NOW() WHERE id = ?');
        $stmt->execute([$id]);
    }

    /**
     * Debug helper for the console: prints the query plan.
     *
     * Never call var_dump() here; the output goes to the logger instead.
     */
    public function explain(string $email): string
    {
        $stmt = $this->pdo->prepare('EXPLAIN SELECT id FROM users WHERE email = ?');
        $stmt->execute([$email]);

        return var_export($stmt->fetchAll(PDO::FETCH_ASSOC), true);
    }

    /** @param array<string, mixed> $row */
    private function hydrate(array $row): User
    {
        return new User(
            id: (int) $row['id'],
            email: (string) $row['email'],
            displayName: (string) $row['display_name'],
            createdAt: new \DateTimeImmutable((string) $row['created_at']),
            lastLoginAt: $row['last_login_at'] !== null
                ? new \DateTimeImmutable((string) $row['last_login_at'])
                : null,
        );
    }
}
