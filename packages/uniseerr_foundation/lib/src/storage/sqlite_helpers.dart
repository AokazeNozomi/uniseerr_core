import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:path/path.dart' as path;
import 'package:sqlite3/open.dart' as sqlite_open;
import 'package:sqlite3/sqlite3.dart';

import '../files/path_safety.dart';

bool _linuxSqliteOverrideInstalled = false;

ffi.DynamicLibrary _openLinuxSqliteLibrary() {
  for (final candidate in const <String>['libsqlite3.so.0', 'libsqlite3.so']) {
    try {
      return ffi.DynamicLibrary.open(candidate);
    } on ArgumentError {
      continue;
    }
  }
  return ffi.DynamicLibrary.open('libsqlite3.so.0');
}

void _ensureLinuxSqliteLibraryLoaded() {
  if (_linuxSqliteOverrideInstalled || !Platform.isLinux) {
    return;
  }
  sqlite_open.open.overrideFor(
    sqlite_open.OperatingSystem.linux,
    _openLinuxSqliteLibrary,
  );
  _linuxSqliteOverrideInstalled = true;
}

/// Represents a versioned, forward-only SQLite schema migration.
class DatabaseMigration {
  const DatabaseMigration({
    required this.version,
    required this.description,
    required this.up,
  });

  final int version;
  final String description;
  final void Function(Database database) up;
}

/// Manages a SQLite database configured with WAL journaling, foreign keys,
/// busy timeout, `0600` POSIX permissions, `BEGIN IMMEDIATE` transactions, and
/// tracked migrations.
class SqliteDatabaseManager {
  SqliteDatabaseManager._({required this.database, required this.databasePath});

  final Database database;
  final String databasePath;
  bool _inTransaction = false;

  /// Opens (or creates) a SQLite database at [filePath], creating parent
  /// directories as needed and restricting permissions to `0600` on POSIX.
  factory SqliteDatabaseManager.open(
    String filePath, {
    int busyTimeoutMilliseconds = 5000,
  }) {
    if (filePath.trim().isEmpty) {
      throw ArgumentError.value(filePath, 'filePath', 'Must not be empty.');
    }
    if (busyTimeoutMilliseconds < 0) {
      throw ArgumentError.value(
        busyTimeoutMilliseconds,
        'busyTimeoutMilliseconds',
        'Must be >= 0.',
      );
    }

    final isMemory = filePath == ':memory:';
    if (!isMemory) {
      final parentDirectory = Directory(path.dirname(filePath));
      if (!parentDirectory.existsSync()) {
        parentDirectory.createSync(recursive: true);
      }
      final databaseFile = File(filePath);
      if (!databaseFile.existsSync()) {
        var createdDatabaseFile = false;
        try {
          databaseFile.createSync(exclusive: true);
          createdDatabaseFile = true;
          _restrictPosixPermissions(filePath);
        } on PathExistsException {
          _restrictPosixPermissions(filePath);
        } catch (_) {
          if (createdDatabaseFile && databaseFile.existsSync()) {
            try {
              databaseFile.deleteSync();
            } on FileSystemException {
              // Best-effort cleanup of failed pre-created database file.
            }
          }
          rethrow;
        }
      } else {
        _restrictPosixPermissions(filePath);
      }
    }

    _ensureLinuxSqliteLibraryLoaded();
    final database = isMemory ? sqlite3.openInMemory() : sqlite3.open(filePath);
    try {
      _configurePragmas(
        database,
        isMemory: isMemory,
        busyTimeoutMilliseconds: busyTimeoutMilliseconds,
      );
      if (!isMemory) {
        _restrictPosixPermissions(filePath);
      }
    } catch (_) {
      database.dispose();
      rethrow;
    }

    return SqliteDatabaseManager._(database: database, databasePath: filePath);
  }

  /// Opens an isolated in-memory SQLite database with standard PRAGMAs applied.
  factory SqliteDatabaseManager.inMemory({int busyTimeoutMilliseconds = 5000}) {
    return SqliteDatabaseManager.open(
      ':memory:',
      busyTimeoutMilliseconds: busyTimeoutMilliseconds,
    );
  }

  static void _configurePragmas(
    Database database, {
    required bool isMemory,
    required int busyTimeoutMilliseconds,
  }) {
    if (!isMemory) {
      database.execute('PRAGMA journal_mode = WAL;');
    }
    database
      ..execute('PRAGMA foreign_keys = ON;')
      ..execute('PRAGMA busy_timeout = $busyTimeoutMilliseconds;')
      ..execute('PRAGMA synchronous = NORMAL;');
  }

  static void _restrictPosixPermissions(String filePath) {
    if (Platform.isWindows) {
      return;
    }
    for (final candidate in <String>[
      filePath,
      '$filePath-wal',
      '$filePath-shm',
    ]) {
      if (File(candidate).existsSync()) {
        applyContainerPermissions(
          candidate,
          mode: privateFileMode,
          failOnError: true,
        );
      }
    }
  }

  /// Runs [action] inside a `BEGIN IMMEDIATE` transaction, rolling back on any
  /// thrown exception. Nested calls throw [StateError].
  T runInImmediateTransaction<T>(T Function(Database database) action) {
    if (_inTransaction) {
      throw StateError(
        'Nested runInImmediateTransaction calls are not supported.',
      );
    }
    _inTransaction = true;
    database.execute('BEGIN IMMEDIATE;');
    try {
      final result = action(database);
      database.execute('COMMIT;');
      return result;
    } catch (_) {
      try {
        database.execute('ROLLBACK;');
      } on SqliteException {
        // Ignore rollback failure if SQLite already aborted the transaction.
      }
      rethrow;
    } finally {
      _inTransaction = false;
    }
  }

  /// Applies pending [migrations] in ascending version order, recording each
  /// inside `schema_migrations` within a `BEGIN IMMEDIATE` transaction.
  ///
  /// Returns the number of newly applied migrations.
  int migrate(List<DatabaseMigration> migrations) {
    final seenVersions = <int>{};
    for (final migration in migrations) {
      if (migration.version <= 0) {
        throw ArgumentError.value(
          migration.version,
          'version',
          'Migration version must be > 0.',
        );
      }
      if (!seenVersions.add(migration.version)) {
        throw ArgumentError.value(
          migration.version,
          'version',
          'Duplicate migration version ${migration.version}.',
        );
      }
    }

    _ensureMigrationsTable();

    final sorted = List<DatabaseMigration>.from(migrations)
      ..sort((left, right) => left.version.compareTo(right.version));

    var appliedCount = 0;
    for (final migration in sorted) {
      final applied = runInImmediateTransaction((database) {
        final existing = database.select(
          'SELECT 1 FROM schema_migrations WHERE version = ? LIMIT 1;',
          <Object?>[migration.version],
        );
        if (existing.isNotEmpty) {
          return false;
        }
        migration.up(database);
        database.execute(
          'INSERT INTO schema_migrations (version, description, applied_at) '
          'VALUES (?, ?, ?);',
          <Object?>[
            migration.version,
            migration.description,
            DateTime.now().toUtc().toIso8601String(),
          ],
        );
        return true;
      });
      if (applied) {
        appliedCount += 1;
      }
    }

    if (databasePath != ':memory:') {
      _restrictPosixPermissions(databasePath);
    }

    return appliedCount;
  }

  /// Returns the highest applied migration version, or `0` if none exist.
  int get schemaVersion {
    _ensureMigrationsTable();
    final rows = database.select(
      'SELECT MAX(version) AS max_version FROM schema_migrations;',
    );
    if (rows.isEmpty) {
      return 0;
    }
    final value = rows.first['max_version'];
    return value is int ? value : 0;
  }

  void _ensureMigrationsTable() {
    database.execute(
      'CREATE TABLE IF NOT EXISTS schema_migrations ('
      '  version INTEGER PRIMARY KEY,'
      '  description TEXT NOT NULL,'
      '  applied_at TEXT NOT NULL'
      ');',
    );
  }

  /// Releases the underlying SQLite connection.
  void close() => database.dispose();
}
