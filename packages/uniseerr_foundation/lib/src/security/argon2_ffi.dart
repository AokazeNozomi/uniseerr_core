import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../errors/domain_errors.dart';

/// Asynchronous password hashing and verification contract.
abstract interface class PasswordHasher {
  Future<String> hash(String password);

  Future<bool> verify(String password, String encodedHash);

  /// Verifies [password] against [storedHash], executing a constant-cost dummy
  /// verification and returning `false` when [storedHash] is `null` or empty.
  Future<bool> verifyWithDummyTiming({
    required String password,
    required String? storedHash,
  });
}

typedef _Argon2idHashEncodedNative = ffi.Int32 Function(
  ffi.Uint32 tCost,
  ffi.Uint32 mCost,
  ffi.Uint32 parallelism,
  ffi.Pointer<ffi.Uint8> password,
  ffi.Size passwordLength,
  ffi.Pointer<ffi.Uint8> salt,
  ffi.Size saltLength,
  ffi.Size hashLength,
  ffi.Pointer<ffi.Uint8> encoded,
  ffi.Size encodedLength,
);

typedef _Argon2idHashEncodedDart = int Function(
  int tCost,
  int mCost,
  int parallelism,
  ffi.Pointer<ffi.Uint8> password,
  int passwordLength,
  ffi.Pointer<ffi.Uint8> salt,
  int saltLength,
  int hashLength,
  ffi.Pointer<ffi.Uint8> encoded,
  int encodedLength,
);

typedef _Argon2idVerifyNative = ffi.Int32 Function(
  ffi.Pointer<Utf8> encoded,
  ffi.Pointer<ffi.Uint8> password,
  ffi.Size passwordLength,
);

typedef _Argon2idVerifyDart = int Function(
  ffi.Pointer<Utf8> encoded,
  ffi.Pointer<ffi.Uint8> password,
  int passwordLength,
);

const List<String> _defaultLibraryCandidates = <String>[
  'libargon2.so.1',
  'libargon2.so',
  'libargon2.dylib',
  'argon2.dll',
];

const int _argon2Ok = 0;
const int _argon2VerifyMismatch = -35;

/// Bounded async concurrency gate preventing login floods from exhausting
/// memory or CPU.
class _ConcurrencyLimiter {
  _ConcurrencyLimiter(this._maxConcurrency) {
    if (_maxConcurrency <= 0) {
      throw ArgumentError.value(
        _maxConcurrency,
        'maxConcurrency',
        'Must be > 0.',
      );
    }
  }

  final int _maxConcurrency;
  int _active = 0;
  final Queue<Completer<void>> _waiters = Queue<Completer<void>>();

  Future<T> run<T>(Future<T> Function() action) async {
    await _acquire();
    try {
      return await action();
    } finally {
      _release();
    }
  }

  Future<void> _acquire() {
    if (_active < _maxConcurrency) {
      _active += 1;
      return Future<void>.value();
    }
    final completer = Completer<void>();
    _waiters.addLast(completer);
    return completer.future;
  }

  void _release() {
    if (_waiters.isNotEmpty) {
      final next = _waiters.removeFirst();
      next.complete();
    } else {
      _active -= 1;
    }
  }
}

ffi.DynamicLibrary _openArgon2Library(String? libraryPath) {
  final candidates = libraryPath != null && libraryPath.isNotEmpty
      ? <String>[libraryPath]
      : _defaultLibraryCandidates;

  Object? lastError;
  for (final candidate in candidates) {
    try {
      return ffi.DynamicLibrary.open(candidate);
    } on ArgumentError catch (error) {
      lastError = error;
    } on UnsupportedError catch (error) {
      lastError = error;
    }
  }
  throw UnsupportedError(
    'Unable to load libargon2 (tried: ${candidates.join(', ')}). '
    'Last error: $lastError',
  );
}

Uint8List _generateSalt(int length) {
  final random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}

String _unpaddedBase64(List<int> bytes) =>
    base64Encode(bytes).replaceAll('=', '');

int _utf8ByteLengthWithinLimit(String value, int limit) {
  var total = 0;
  for (final rune in value.runes) {
    if (rune <= 0x7f) {
      total += 1;
    } else if (rune <= 0x7ff) {
      total += 2;
    } else if (rune <= 0xffff) {
      total += 3;
    } else {
      total += 4;
    }
    if (total > limit) {
      return total;
    }
  }
  return total;
}

String _hashInIsolate({
  required String? libraryPath,
  required int timeCost,
  required int memoryCostKib,
  required int parallelism,
  required Uint8List passwordBytes,
  required Uint8List saltBytes,
  required int hashLength,
  required int encodedBufferSize,
}) {
  final library = _openArgon2Library(libraryPath);
  final hashEncoded = library
      .lookupFunction<_Argon2idHashEncodedNative, _Argon2idHashEncodedDart>(
        'argon2id_hash_encoded',
      );

  final passwordPointer = calloc<ffi.Uint8>(
    passwordBytes.isEmpty ? 1 : passwordBytes.length,
  );
  final saltPointer = calloc<ffi.Uint8>(saltBytes.length);
  final encodedPointer = calloc<ffi.Uint8>(encodedBufferSize);

  try {
    passwordPointer.asTypedList(passwordBytes.length).setAll(0, passwordBytes);
    saltPointer.asTypedList(saltBytes.length).setAll(0, saltBytes);

    final status = hashEncoded(
      timeCost,
      memoryCostKib,
      parallelism,
      passwordPointer,
      passwordBytes.length,
      saltPointer,
      saltBytes.length,
      hashLength,
      encodedPointer,
      encodedBufferSize,
    );
    if (status != _argon2Ok) {
      throw StateError('argon2id_hash_encoded failed with code $status.');
    }
    return encodedPointer.cast<Utf8>().toDartString();
  } finally {
    for (var index = 0; index < passwordBytes.length; index++) {
      passwordPointer[index] = 0;
    }
    calloc.free(passwordPointer);
    calloc.free(saltPointer);
    calloc.free(encodedPointer);
  }
}

bool _verifyInIsolate({
  required String? libraryPath,
  required String encodedHash,
  required Uint8List passwordBytes,
}) {
  final library = _openArgon2Library(libraryPath);
  final verifyFunction = library
      .lookupFunction<_Argon2idVerifyNative, _Argon2idVerifyDart>(
        'argon2id_verify',
      );

  final encodedPointer = encodedHash.toNativeUtf8(allocator: calloc);
  final passwordPointer = calloc<ffi.Uint8>(
    passwordBytes.isEmpty ? 1 : passwordBytes.length,
  );

  try {
    passwordPointer.asTypedList(passwordBytes.length).setAll(0, passwordBytes);
    final status = verifyFunction(
      encodedPointer,
      passwordPointer,
      passwordBytes.length,
    );
    if (status == _argon2Ok) {
      return true;
    }
    if (status == _argon2VerifyMismatch) {
      return false;
    }
    return false;
  } finally {
    for (var index = 0; index < passwordBytes.length; index++) {
      passwordPointer[index] = 0;
    }
    calloc.free(encodedPointer);
    calloc.free(passwordPointer);
  }
}

/// Native `libargon2` Argon2id password hasher executing inside `Isolate.run`
/// behind a bounded concurrency gate.
class Argon2FfiHasher implements PasswordHasher {
  Argon2FfiHasher({
    this.timeCost = defaultTimeCost,
    this.memoryCostKib = defaultMemoryCostKib,
    this.parallelism = defaultParallelism,
    this.saltLength = defaultSaltLength,
    this.hashLength = defaultHashLength,
    this.maxConcurrency = defaultMaxConcurrency,
    this.maxPasswordBytes = defaultMaxPasswordBytes,
    this.libraryPath,
  }) {
    if (timeCost < 1) {
      throw ArgumentError.value(timeCost, 'timeCost', 'Must be >= 1.');
    }
    if (parallelism < 1) {
      throw ArgumentError.value(parallelism, 'parallelism', 'Must be >= 1.');
    }
    if (memoryCostKib < 8 * parallelism) {
      throw ArgumentError.value(
        memoryCostKib,
        'memoryCostKib',
        'Must be >= 8 * parallelism.',
      );
    }
    if (saltLength < 8) {
      throw ArgumentError.value(saltLength, 'saltLength', 'Must be >= 8.');
    }
    if (hashLength < 16) {
      throw ArgumentError.value(hashLength, 'hashLength', 'Must be >= 16.');
    }
    if (maxConcurrency <= 0) {
      throw ArgumentError.value(
        maxConcurrency,
        'maxConcurrency',
        'Must be > 0.',
      );
    }
    if (maxPasswordBytes <= 0) {
      throw ArgumentError.value(
        maxPasswordBytes,
        'maxPasswordBytes',
        'Must be > 0.',
      );
    }
    _limiter = _ConcurrencyLimiter(maxConcurrency);
    _dummyHash = buildDummyHash(
      timeCost: timeCost,
      memoryCostKib: memoryCostKib,
      parallelism: parallelism,
      saltLength: saltLength,
      hashLength: hashLength,
    );
  }

  static const int defaultTimeCost = 3;
  static const int defaultMemoryCostKib = 65536;
  static const int defaultParallelism = 1;
  static const int defaultSaltLength = 16;
  static const int defaultHashLength = 32;
  static const int defaultMaxConcurrency = 2;
  static const int defaultMaxPasswordBytes = 1024;

  final int timeCost;
  final int memoryCostKib;
  final int parallelism;
  final int saltLength;
  final int hashLength;
  final int maxConcurrency;
  final int maxPasswordBytes;
  final String? libraryPath;

  late final _ConcurrencyLimiter _limiter;
  late final String _dummyHash;

  /// Returns a safely oversized native buffer length for an encoded PHC string.
  static int encodedBufferLength({
    required int saltLength,
    required int hashLength,
  }) {
    final saltEncoded = ((saltLength + 2) ~/ 3) * 4;
    final hashEncoded = ((hashLength + 2) ~/ 3) * 4;
    return 128 + saltEncoded + hashEncoded + 16;
  }

  /// Builds a valid Argon2id PHC dummy hash matching the configured cost
  /// parameters so unknown-user verifications execute at matching cost.
  static String buildDummyHash({
    int timeCost = defaultTimeCost,
    int memoryCostKib = defaultMemoryCostKib,
    int parallelism = defaultParallelism,
    int saltLength = defaultSaltLength,
    int hashLength = defaultHashLength,
  }) {
    final salt = _unpaddedBase64(List<int>.filled(saltLength, 0x5a));
    final hash = _unpaddedBase64(List<int>.filled(hashLength, 0xa5));
    return '\$argon2id\$v=19\$m=$memoryCostKib,t=$timeCost,p=$parallelism'
        '\$$salt\$$hash';
  }

  /// Returns `true` if a compatible `libargon2` shared library can be loaded
  /// with `argon2id_hash_encoded` and `argon2id_verify` symbols.
  static bool isAvailable({String? libraryPath}) {
    try {
      final library = _openArgon2Library(libraryPath);
      library
        ..lookup<ffi.NativeFunction<_Argon2idHashEncodedNative>>(
          'argon2id_hash_encoded',
        )
        ..lookup<ffi.NativeFunction<_Argon2idVerifyNative>>('argon2id_verify');
      return true;
    } on UnsupportedError {
      return false;
    } on ArgumentError {
      return false;
    }
  }

  void _validatePasswordLength(String password) {
    if (_utf8ByteLengthWithinLimit(password, maxPasswordBytes) >
        maxPasswordBytes) {
      throw ValidationError(
        'Password exceeds maximum allowed length of $maxPasswordBytes bytes.',
      );
    }
  }

  @override
  Future<String> hash(String password) async {
    _validatePasswordLength(password);
    final configuredPath = libraryPath;
    final configuredTimeCost = timeCost;
    final configuredMemoryCost = memoryCostKib;
    final configuredParallelism = parallelism;
    final configuredSaltLength = saltLength;
    final configuredHashLength = hashLength;

    return _limiter.run(() async {
      final saltBytes = _generateSalt(configuredSaltLength);
      final passwordBytes = Uint8List.fromList(utf8.encode(password));
      final bufferSize = encodedBufferLength(
        saltLength: configuredSaltLength,
        hashLength: configuredHashLength,
      );
      try {
        return await Isolate.run(
          () => _hashInIsolate(
            libraryPath: configuredPath,
            timeCost: configuredTimeCost,
            memoryCostKib: configuredMemoryCost,
            parallelism: configuredParallelism,
            passwordBytes: passwordBytes,
            saltBytes: saltBytes,
            hashLength: configuredHashLength,
            encodedBufferSize: bufferSize,
          ),
        );
      } finally {
        passwordBytes.fillRange(0, passwordBytes.length, 0);
      }
    });
  }

  @override
  Future<bool> verify(String password, String encodedHash) async {
    _validatePasswordLength(password);
    final configuredPath = libraryPath;

    return _limiter.run(() async {
      final passwordBytes = Uint8List.fromList(utf8.encode(password));
      try {
        return await Isolate.run(
          () => _verifyInIsolate(
            libraryPath: configuredPath,
            encodedHash: encodedHash,
            passwordBytes: passwordBytes,
          ),
        );
      } finally {
        passwordBytes.fillRange(0, passwordBytes.length, 0);
      }
    });
  }

  @override
  Future<bool> verifyWithDummyTiming({
    required String password,
    required String? storedHash,
  }) async {
    if (storedHash == null || storedHash.isEmpty) {
      await verify(password, _dummyHash);
      return false;
    }
    return verify(password, storedHash);
  }
}
