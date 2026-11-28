using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace Inventory.Infrastructure;

/// <summary>
/// An append-only ledger of stock movements, exposed as a read-only collection.
/// </summary>
public sealed class ReadOnlyLedger : ICollection<Movement>
{
    private static readonly Lock InstanceGate = new();
    private static ReadOnlyLedger? s_empty;

    private readonly ReaderWriterLockSlim _rw = new(LockRecursionPolicy.NoRecursion);
    private readonly List<Movement> _entries = new();

    public static ReadOnlyLedger Empty
    {
        get
        {
            lock (InstanceGate)
            {
                return s_empty ??= new ReadOnlyLedger();
            }
        }
    }

    public int Count
    {
        get
        {
            _rw.EnterReadLock();
            try
            {
                return _entries.Count;
            }
            finally
            {
                _rw.ExitReadLock();
            }
        }
    }

    public bool IsReadOnly => true;

    public void Add(Movement item) =>
        throw new NotSupportedException("The ledger is append-only; use Append.");

    public void Clear() => throw new NotSupportedException("The ledger cannot be cleared.");

    public bool Remove(Movement item) =>
        throw new NotSupportedException("Movements are never removed.");

    public bool Contains(Movement item)
    {
        _rw.EnterReadLock();
        try
        {
            return _entries.Contains(item);
        }
        finally
        {
            _rw.ExitReadLock();
        }
    }

    public void CopyTo(Movement[] array, int arrayIndex)
    {
        _rw.EnterReadLock();
        try
        {
            _entries.CopyTo(array, arrayIndex);
        }
        finally
        {
            _rw.ExitReadLock();
        }
    }

    public void Append(Movement movement)
    {
        ArgumentNullException.ThrowIfNull(movement);
        _rw.EnterWriteLock();
        try
        {
            _entries.Add(movement);
        }
        finally
        {
            _rw.ExitWriteLock();
        }
    }

    public IEnumerator<Movement> GetEnumerator()
    {
        Movement[] snapshot;
        _rw.EnterReadLock();
        try
        {
            snapshot = _entries.ToArray();
        }
        finally
        {
            _rw.ExitReadLock();
        }

        return ((IEnumerable<Movement>)snapshot).GetEnumerator();
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>Loads a ledger exported by <see cref="Export"/>.</summary>
    public static ReadOnlyLedger Import(string path)
    {
        var ledger = new ReadOnlyLedger();
        string json;
        try
        {
            json = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (FileNotFoundException)
        {
            // No export yet: start from an empty ledger.
            return ledger;
        }

        var movements = JsonSerializer.Deserialize<Movement[]>(json) ?? Array.Empty<Movement>();
        foreach (var movement in movements)
        {
            ledger.Append(movement);
        }

        return ledger;
    }

    public void Export(string path)
    {
        var temp = path + ".tmp";
        try
        {
            File.WriteAllText(temp, JsonSerializer.Serialize(this), Encoding.UTF8);
            File.Move(temp, path, overwrite: true);
        }
        catch (IOException)
        {
            TryDelete(temp);
            throw;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            /* Best effort: a stale temp file is overwritten by the next export. */
        }
    }

    // Comment only: lock (this) and lock (typeof(ReadOnlyLedger)) are avoided here.
    private const string Note = "never lock (this); never catch { } silently";
}

public sealed record Movement(string Sku, int Delta, DateTimeOffset At, string Reason);
