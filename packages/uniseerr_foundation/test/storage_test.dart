import 'dart:io';

import 'package:path/path.dart' as path;
import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/storage/sqlite_helpers.dart';
import 'package:uniseerr_foundation/src/storage/ttl_cache.dart';

void main() {
  group('SqliteDatabaseManager', () {
    late Directory tempDirectory;

    setUp(() {
      tempDirectory = Directory.systemTemp.createTempSync('uniseerr_sqlite_');
    });

    tearDown(() {
      if (tempDirectory.existsSync()) {
        tempDirectory.deleteSync(recursive: true);
      }
    });

    test('opens file database with WAL, foreign keys, busy timeout, and migrations', () {
      final dbPath = path.join(tempDirectory.path, 'nested', 'state.db');
      final manager = SqliteDatabaseManager.open(dbPath);
      addTearDown(manager.close);

      expect(File(dbPath).existsSync(), isTrue);
      if (!Platform.isWindows) {
        expect(File(dbPath).statSync().mode & 0x1FF, 0x180);
        for (final sidecarPath in <String>['$dbPath-wal', '$dbPath-shm']) {
          final sidecar = File(sidecarPath);
          if (sidecar.existsSync()) {
            expect(sidecar.statSync().mode & 0x1FF, 0x180);
          }
        }
      }
      expect(
        manager.database.select('PRAGMA journal_mode;').first.values.first,
        'wal',
      );
      expect(
        manager.database.select('PRAGMA foreign_keys;').first.values.first,
        1,
      );
      expect(
        manager.database.select('PRAGMA busy_timeout;').first.values.first,
        5000,
      );

      final migrations = <DatabaseMigration>[
        DatabaseMigration(
          version: 2,
          description: 'create child table',
          up: (db) => db.execute(
            'CREATE TABLE items ('
            '  id INTEGER PRIMARY KEY,'
            '  parent_id INTEGER NOT NULL REFERENCES parents(id)'
            ');',
          ),
        ),
        DatabaseMigration(
          version: 1,
          description: 'create parent table',
          up: (db) => db.execute(
            'CREATE TABLE parents (id INTEGER PRIMARY KEY, name TEXT NOT NULL);',
          ),
        ),
      ];

      expect(manager.migrate(migrations), 2);
      expect(manager.schemaVersion, 2);
      // Idempotent rerun applies zero migrations.
      expect(manager.migrate(migrations), 0);

      // Foreign key enforcement works.
      expect(
        () => manager.database.execute(
          'INSERT INTO items (id, parent_id) VALUES (1, 999);',
        ),
        throwsA(isA<Exception>()),
      );
    });

    test('runInImmediateTransaction commits and rolls back on failure', () {
      final manager = SqliteDatabaseManager.inMemory();
      addTearDown(manager.close);

      manager.database.execute(
        'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);',
      );

      manager.runInImmediateTransaction((db) {
        db.execute("INSERT INTO notes (id, body) VALUES (1, 'saved');");
      });

      expect(
        () => manager.runInImmediateTransaction((db) {
          db.execute("INSERT INTO notes (id, body) VALUES (2, 'rolled back');");
          throw StateError('abort');
        }),
        throwsA(isA<StateError>()),
      );

      final rows = manager.database.select('SELECT id, body FROM notes;');
      expect(rows, hasLength(1));
      expect(rows.first['body'], 'saved');
    });

    test('rejects duplicate and non-positive migration versions', () {
      final manager = SqliteDatabaseManager.inMemory();
      addTearDown(manager.close);

      expect(
        () => manager.migrate(<DatabaseMigration>[
          DatabaseMigration(version: 0, description: 'bad', up: (_) {}),
        ]),
        throwsArgumentError,
      );
      expect(
        () => manager.migrate(<DatabaseMigration>[
          DatabaseMigration(version: 1, description: 'a', up: (_) {}),
          DatabaseMigration(version: 1, description: 'b', up: (_) {}),
        ]),
        throwsArgumentError,
      );
    });
  });

  group('TtlCache', () {
    test(
      'enforces TTL expiration, LRU eviction, prefix invalidation, and clear',
      () {
        var now = DateTime.utc(2026, 6, 1, 12, 0, 0);
        final cache = TtlCache<String, String>(
          maxEntries: 2,
          defaultTtl: const Duration(seconds: 60),
          clock: () => now,
        );

        cache.set('user:1', 'alice');
        cache.set('user:2', 'bob', ttl: const Duration(seconds: 10));
        // Touch user:1 so user:2 becomes LRU.
        expect(cache.get('user:1'), 'alice');
        cache.set('item:1', 'book');
        expect(cache.containsKey('user:1'), isTrue);
        expect(cache.containsKey('user:2'), isFalse);
        expect(cache.containsKey('item:1'), isTrue);

        // TTL expiration removes stale entry.
        now = now.add(const Duration(seconds: 61));
        expect(cache.get('user:1'), isNull);
        expect(cache.length, 0);

        cache.set('user:10', 'carol');
        cache.set('user:11', 'dave');
        expect(cache.invalidatePrefix('user:'), 2);
        expect(cache.length, 0);

        cache.set('other:1', 'value');
        cache.clear();
        expect(cache.length, 0);
      },
    );
  });
}
