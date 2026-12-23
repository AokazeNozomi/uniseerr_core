import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:path/path.dart' as path;
import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/errors/domain_errors.dart';
import 'package:uniseerr_foundation/src/files/archive_extractor.dart';
import 'package:uniseerr_foundation/src/files/path_safety.dart';

void main() {
  group('path_safety', () {
    late Directory tempDirectory;

    setUp(() {
      tempDirectory = Directory.systemTemp.createTempSync('uniseerr_files_');
    });

    tearDown(() {
      if (tempDirectory.existsSync()) {
        tempDirectory.deleteSync(recursive: true);
      }
    });

    test(
      'sanitizePathSegment cleans reserved chars, dots, and UTF-8 bounds',
      () {
        expect(
          sanitizePathSegment('  Hello<>:"/\\|?*\x00World  '),
          'Hello World',
        );
        expect(sanitizePathSegment('..'), 'item');
        expect(sanitizePathSegment('.'), 'item');
        expect(sanitizePathSegment('   ...   ', fallback: 'safe'), 'safe');

        // Multi-byte UTF-8 Japanese string must truncate cleanly without invalid bytes.
        final truncated = sanitizePathSegment('あいうえおかきくけこ', maxBytes: 10);
        expect(utf8.encode(truncated).length, lessThanOrEqualTo(10));
        expect(truncated, 'あいう');
      },
    );

    test('sanitizeFilename preserves safe extension within maxBytes', () {
      expect(sanitizeFilename('My:Book?.cbz'), 'My Book.cbz');
      final longName = '${'あ' * 30}.cbz';
      final result = sanitizeFilename(longName, maxBytes: 25);
      expect(result.endsWith('.cbz'), isTrue);
      expect(utf8.encode(result).length, lessThanOrEqualTo(25));
    });

    test(
      'resolvePathWithinRoot permits children and blocks traversal/escapes',
      () {
        final root = Directory(path.join(tempDirectory.path, 'root'))
          ..createSync(recursive: true);
        final insideFile = File(path.join(root.path, 'nested', 'page.png'))
          ..createSync(recursive: true);

        final resolved = resolvePathWithinRoot(root, 'nested/page.png');
        expect(
          resolved.toLowerCase(),
          insideFile.resolveSymbolicLinksSync().toLowerCase(),
        );

        for (final badPath in <String>[
          '',
          '../outside.txt',
          'nested/../../outside.txt',
          '/etc/passwd',
          r'\windows\system32',
          r'C:\Windows\System32',
          'nested\x00file.txt',
        ]) {
          expect(
            () => resolvePathWithinRoot(root, badPath),
            throwsA(
              isA<ForbiddenError>().having(
                (error) => error.message,
                'message',
                'Access to path is forbidden.',
              ),
            ),
            reason: 'Should reject "$badPath" with uniform ForbiddenError',
          );
        }

        // Symlink escape must also throw the exact same uniform ForbiddenError.
        final outsideDirectory = Directory(
          path.join(tempDirectory.path, 'outside'),
        )..createSync(recursive: true);
        final outsideFile = File(path.join(outsideDirectory.path, 'secret.txt'))
          ..writeAsStringSync('top-secret');
        final link = Link(path.join(root.path, 'escape_link'));
        var linkCreated = false;
        try {
          link.createSync(outsideFile.path);
          linkCreated = true;
        } on FileSystemException {
          // Windows without Developer Mode / elevated symlink privilege may disallow links.
        }
        if (linkCreated) {
          expect(
            () => resolvePathWithinRoot(root, 'escape_link'),
            throwsA(
              isA<ForbiddenError>().having(
                (error) => error.message,
                'message',
                'Access to path is forbidden.',
              ),
            ),
          );
        }
      },
    );

    test('atomicWriteFile writes and replaces files cleanly', () async {
      final destination = File(
        path.join(tempDirectory.path, 'sub', 'data.json'),
      );
      await atomicWriteFile(destination, utf8.encode('{"v":1}'));
      expect(await destination.readAsString(), '{"v":1}');

      await atomicWriteFile(destination, utf8.encode('{"v":2}'));
      expect(await destination.readAsString(), '{"v":2}');

      // No leftover temp siblings.
      final siblings = destination.parent.listSync();
      expect(siblings.length, 1);
    });

    test(
      'atomicWriteFile rejects symlinks and enforces private 0600 mode',
      () async {
        final realDirectory = Directory(path.join(tempDirectory.path, 'real'))
          ..createSync(recursive: true);
        final targetFile = File(path.join(realDirectory.path, 'target.txt'))
          ..writeAsStringSync('original');

        final parentLink = Link(path.join(tempDirectory.path, 'parent_link'));
        var symlinksSupported = false;
        try {
          parentLink.createSync(realDirectory.path);
          symlinksSupported = true;
        } on FileSystemException {
          // Windows without Developer Mode / elevated privilege disallows symlinks.
        }
        if (symlinksSupported) {
          await expectLater(
            atomicWriteFile(
              File(path.join(parentLink.path, 'secret.txt')),
              utf8.encode('nope'),
              posixMode: privateFileMode,
            ),
            throwsA(isA<ForbiddenError>()),
          );

          final fileLink = Link(path.join(realDirectory.path, 'file_link'));
          fileLink.createSync(targetFile.path);
          await expectLater(
            atomicWriteFile(
              File(fileLink.path),
              utf8.encode('nope'),
              posixMode: privateFileMode,
            ),
            throwsA(isA<ForbiddenError>()),
          );
        }

        if (!Platform.isWindows) {
          // H4: applyContainerPermissions fails closed on error for private mode / failOnError.
          expect(
            () => applyContainerPermissions(
              path.join(tempDirectory.path, 'does-not-exist-file'),
              mode: privateFileMode,
            ),
            throwsA(isA<FileSystemException>()),
          );
          expect(
            () => applyContainerPermissions(
              path.join(tempDirectory.path, 'does-not-exist-other'),
              failOnError: true,
            ),
            throwsA(isA<FileSystemException>()),
          );

          final privateDirectory = Directory(
            path.join(tempDirectory.path, 'private_dir'),
          )..createSync(recursive: true);
          Process.runSync('chmod', <String>['0700', privateDirectory.path]);
          final secretFile = File(
            path.join(privateDirectory.path, 'secret.dat'),
          );
          await atomicWriteFile(
            secretFile,
            utf8.encode('top-secret'),
            posixMode: privateFileMode,
          );
          expect(secretFile.statSync().mode & 0x1FF, 0x180);
          // Must NOT widen destination.parent to 0775.
          expect(privateDirectory.statSync().mode & 0x1FF, 0x1C0);
        }
      },
    );

    test(
      'atomicPromoteDirectory restores stagedDirectory if final rename fails',
      () async {
        final staged = Directory(path.join(tempDirectory.path, 'staged_keep'))
          ..createSync(recursive: true);
        File(path.join(staged.path, 'precious.txt')).writeAsStringSync('keep');

        final existingFinal = Directory(
          path.join(tempDirectory.path, 'existing_final'),
        )..createSync(recursive: true);
        final lockFile = File(path.join(existingFinal.path, 'held.lock'))
          ..writeAsStringSync('lock');

        final handle = lockFile.openSync(mode: FileMode.append);
        var renameFailed = false;
        try {
          await atomicPromoteDirectory(staged, existingFinal);
        } on FileSystemException {
          renameFailed = true;
        } finally {
          handle.closeSync();
        }

        if (renameFailed) {
          expect(staged.existsSync(), isTrue);
          expect(
            File(path.join(staged.path, 'precious.txt')).readAsStringSync(),
            'keep',
          );
        }
      },
    );

    test(
      'atomicPromoteDirectory promotes new and replaces existing directory',
      () async {
        final stagedOne = Directory(path.join(tempDirectory.path, 'staged_one'))
          ..createSync(recursive: true);
        File(path.join(stagedOne.path, '01.txt')).writeAsStringSync('first');

        final finalDirectory = Directory(
          path.join(tempDirectory.path, 'library', 'work'),
        );
        await atomicPromoteDirectory(stagedOne, finalDirectory);
        expect(
          File(path.join(finalDirectory.path, '01.txt')).readAsStringSync(),
          'first',
        );
        expect(stagedOne.existsSync(), isFalse);

        // Replace existing directory cleanly.
        final stagedTwo = Directory(path.join(tempDirectory.path, 'staged_two'))
          ..createSync(recursive: true);
        File(path.join(stagedTwo.path, '02.txt')).writeAsStringSync('second');

        await atomicPromoteDirectory(stagedTwo, finalDirectory);
        expect(
          File(path.join(finalDirectory.path, '01.txt')).existsSync(),
          isFalse,
        );
        expect(
          File(path.join(finalDirectory.path, '02.txt')).readAsStringSync(),
          'second',
        );
        expect(stagedTwo.existsSync(), isFalse);
      },
    );
  });

  group('ArchiveExtractor', () {
    late Directory tempDirectory;
    const extractor = ArchiveExtractor();

    setUp(() {
      tempDirectory = Directory.systemTemp.createTempSync('uniseerr_archive_');
    });

    tearDown(() {
      if (tempDirectory.existsSync()) {
        tempDirectory.deleteSync(recursive: true);
      }
    });

    test('validateEntryPath rejects unsafe paths', () {
      expect(
        ArchiveExtractor.validateEntryPath('vol1/001.jpg'),
        'vol1/001.jpg',
      );
      expect(ArchiveExtractor.validateEntryPath('vol1/'), 'vol1');

      for (final invalid in <String>[
        '',
        '/',
        r'\etc\passwd',
        'C:/Windows/file.txt',
        '../escape.txt',
        'dir/../../escape.txt',
        'dir//file.txt',
        'bad\x00name.txt',
        'bad\nname.txt',
      ]) {
        expect(
          () => ArchiveExtractor.validateEntryPath(invalid),
          throwsA(isA<ForbiddenError>()),
          reason: 'Should reject "$invalid"',
        );
      }
    });

    test('extractZipArchive extracts valid zip and blocks zip-slip, symlinks, and quotas', () async {
      // Valid ZIP.
      final validArchive = Archive()
        ..addFile(ArchiveFile.string('pages/001.txt', 'hello'))
        ..addFile(ArchiveFile.string('pages/002.txt', 'world'));
      final validZip = File(path.join(tempDirectory.path, 'valid.zip'))
        ..writeAsBytesSync(ZipEncoder().encode(validArchive));
      final validOut = Directory(path.join(tempDirectory.path, 'out_valid'));
      await extractor.extract(validZip, validOut);
      expect(
        File(path.join(validOut.path, 'pages', '001.txt')).readAsStringSync(),
        'hello',
      );

      // Zip-slip traversal.
      final slipArchive = Archive()
        ..addFile(ArchiveFile.string('../evil.txt', 'nope'));
      final slipZip = File(path.join(tempDirectory.path, 'slip.cbz'))
        ..writeAsBytesSync(ZipEncoder().encode(slipArchive));
      final slipOut = Directory(path.join(tempDirectory.path, 'out_slip'));
      await expectLater(
        extractor.extract(slipZip, slipOut),
        throwsA(isA<ForbiddenError>()),
      );

      // Symlink entry.
      final linkArchive = Archive()
        ..addFile(ArchiveFile.symlink('link.txt', '/etc/passwd'));
      final linkZip = File(path.join(tempDirectory.path, 'link.zip'))
        ..writeAsBytesSync(ZipEncoder().encode(linkArchive));
      final linkOut = Directory(path.join(tempDirectory.path, 'out_link'));
      await expectLater(
        extractor.extract(linkZip, linkOut),
        throwsA(isA<ForbiddenError>()),
      );

      // Cumulative uncompressed byte quota.
      final bigArchive = Archive()
        ..addFile(ArchiveFile.bytes('a.bin', List<int>.filled(64, 65)))
        ..addFile(ArchiveFile.bytes('b.bin', List<int>.filled(64, 66)));
      final bigZip = File(path.join(tempDirectory.path, 'big.zip'))
        ..writeAsBytesSync(ZipEncoder().encode(bigArchive));
      final bigOut = Directory(path.join(tempDirectory.path, 'out_big'));
      await expectLater(
        extractor.extractZipArchive(
          bigZip,
          bigOut,
          quotas: const ArchiveQuotas(maxUncompressedBytes: 100),
        ),
        throwsA(isA<UpstreamError>()),
      );

      // File count quota.
      final countOut = Directory(path.join(tempDirectory.path, 'out_count'));
      await expectLater(
        extractor.extractZipArchive(
          bigZip,
          countOut,
          quotas: const ArchiveQuotas(maxFiles: 1),
        ),
        throwsA(isA<UpstreamError>()),
      );
    });

    test('extractZipArchive pre-scan rejects symlinks, unsafe paths, and quotas before ZipDecoder reads entry bodies', () async {
      // Unsupported compression method (99) would cause ZipDecoder to throw
      // ArchiveUnsupportedException (mapped to UpstreamError) if it ever
      // called readBytes() on the symlink entry body.
      final symlinkZip =
          File(path.join(tempDirectory.path, 'prescan_symlink.zip'))
            ..writeAsBytesSync(
              _buildSyntheticZip(<_SyntheticZipEntry>[
                _SyntheticZipEntry(
                  filename: 'evil_link',
                  payload: const <int>[0xDE, 0xAD],
                  compressionMethod: 99,
                  versionMadeBy: 0x031E,
                  externalFileAttributes: 0xA1FF0000,
                  uncompressedSize: 512 * 1024 * 1024,
                ),
              ]),
            );
      await expectLater(
        extractor.extractZipArchive(
          symlinkZip,
          Directory(path.join(tempDirectory.path, 'out_prescan_symlink')),
        ),
        throwsA(
          isA<ForbiddenError>().having(
            (error) => error.message,
            'message',
            contains('Blocked symlink entry in ZIP'),
          ),
        ),
      );

      final traversalZip =
          File(path.join(tempDirectory.path, 'prescan_traversal.zip'))
            ..writeAsBytesSync(
              _buildSyntheticZip(<_SyntheticZipEntry>[
                _SyntheticZipEntry(
                  filename: '../escape.txt',
                  payload: const <int>[0xDE, 0xAD],
                  compressionMethod: 99,
                  uncompressedSize: 2,
                ),
              ]),
            );
      await expectLater(
        extractor.extractZipArchive(
          traversalZip,
          Directory(path.join(tempDirectory.path, 'out_prescan_traversal')),
        ),
        throwsA(isA<ForbiddenError>()),
      );

      final countZip = File(path.join(tempDirectory.path, 'prescan_count.zip'))
        ..writeAsBytesSync(
          _buildSyntheticZip(<_SyntheticZipEntry>[
            _SyntheticZipEntry(
              filename: 'a.bin',
              payload: const <int>[0xDE, 0xAD],
              compressionMethod: 99,
              uncompressedSize: 2,
            ),
            _SyntheticZipEntry(
              filename: 'b.bin',
              payload: const <int>[0xDE, 0xAD],
              compressionMethod: 99,
              uncompressedSize: 2,
            ),
          ]),
        );
      await expectLater(
        extractor.extractZipArchive(
          countZip,
          Directory(path.join(tempDirectory.path, 'out_prescan_count')),
          quotas: const ArchiveQuotas(maxFiles: 1),
        ),
        throwsA(
          isA<UpstreamError>().having(
            (error) => error.message,
            'message',
            contains('maximum file count limit (1)'),
          ),
        ),
      );

      final sizeZip = File(path.join(tempDirectory.path, 'prescan_size.zip'))
        ..writeAsBytesSync(
          _buildSyntheticZip(<_SyntheticZipEntry>[
            _SyntheticZipEntry(
              filename: 'bomb.bin',
              payload: const <int>[0xDE, 0xAD],
              compressionMethod: 99,
              uncompressedSize: 500,
            ),
          ]),
        );
      await expectLater(
        extractor.extractZipArchive(
          sizeZip,
          Directory(path.join(tempDirectory.path, 'out_prescan_size')),
          quotas: const ArchiveQuotas(maxUncompressedBytes: 100),
        ),
        throwsA(
          isA<UpstreamError>().having(
            (error) => error.message,
            'message',
            contains('uncompressed size quota'),
          ),
        ),
      );
    });

    test('parseSevenZipSltOutput accepts clean listing and rejects spoofing/links/quotas', () {
      const validListing = '''
7-Zip 24.08
Listing archive: sample.7z

----------
Path = chapter1
Folder = +
Size = 0
Attributes = D

Path = chapter1/001.png
Folder = -
Size = 512
Attributes = A
''';
      final entries = ArchiveExtractor.parseSevenZipSltOutput(validListing);
      expect(entries, hasLength(2));
      expect(entries[0].isDirectory, isTrue);
      expect(entries[1].path, 'chapter1/001.png');
      expect(entries[1].sizeBytes, 512);

      // Missing separator.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('Path = a.png\nSize = 1'),
        throwsA(isA<UpstreamError>()),
      );

      // Duplicate Path.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = a.png
Path = b.png
Folder = -
Size = 10
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // H3: Duplicate non-Path key.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = a.png
Folder = -
Size = 10
Size = 999999
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // H3: Non-regular Mode prefixes (b, c, p, s, h, l).
      for (final prefix in <String>['b', 'c', 'p', 's', 'h', 'l']) {
        expect(
          () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = special_entry
Folder = -
Size = 0
Mode = ${prefix}rw-r--r--
'''),
          throwsA(isA<ForbiddenError>()),
          reason: 'Should reject Mode prefix "$prefix"',
        );
      }

      // H3: Invalid Folder value and Folder = + with non-zero Size.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = odd_folder
Folder = ?
Size = 0
'''),
        throwsA(isA<ForbiddenError>()),
      );
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = spoofed_dir
Folder = +
Size = 1024
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // Symlink via Symbolic Link field.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = evil_link
Folder = -
Size = 10
Symbolic Link = /etc/passwd
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // Hardlink via Hard Link field.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = evil_hardlink
Folder = -
Size = 10
Hard Link = other.bin
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // Newline-injection spoofing line without "Key = Value".
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = safe.png
spoofed line without equals
Folder = -
Size = 10
'''),
        throwsA(isA<ForbiddenError>()),
      );

      // Missing Size on non-folder entry.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput('''
----------
Path = nosize.png
Folder = -
'''),
        throwsA(isA<UpstreamError>()),
      );

      // Quota exceeded.
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput(
          validListing,
          quotas: const ArchiveQuotas(maxUncompressedBytes: 100),
        ),
        throwsA(isA<UpstreamError>()),
      );
    });

    test('parseBsdtarVerboseOutput accepts clean lines and rejects links/traversal', () {
      const validOutput = '''
drwxr-xr-x  0 user group          0 Jan 01 12:00 book/
-rw-r--r--  0 user group       1024 Jan 01 12:00 book/page1.jpg
''';
      final entries = ArchiveExtractor.parseBsdtarVerboseOutput(validOutput);
      expect(entries, hasLength(2));
      expect(entries[1].sizeBytes, 1024);

      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(
          'lrwxr-xr-x  0 user group          0 Jan 01 12:00 bad -> /etc/passwd',
        ),
        throwsA(isA<ForbiddenError>()),
      );
      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(
          'hrw-r--r--  0 user group       100 Jan 01 12:00 bad link to target',
        ),
        throwsA(isA<ForbiddenError>()),
      );
      // H3: AE_IFREG hardlinks/symlinks formatted with '-' prefix.
      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(
          '-rw-r--r--  0 user group       100 Jan 01 12:00 sneaky link to target',
        ),
        throwsA(isA<ForbiddenError>()),
      );
      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(
          '-rw-r--r--  0 user group       100 Jan 01 12:00 sneaky -> /etc/passwd',
        ),
        throwsA(isA<ForbiddenError>()),
      );
      for (final deviceType in <String>['b', 'c', 'p', 's']) {
        expect(
          () => ArchiveExtractor.parseBsdtarVerboseOutput(
            '${deviceType}rw-r--r--  0 user group         0 Jan 01 12:00 devnode',
          ),
          throwsA(isA<ForbiddenError>()),
        );
      }
      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(
          '-rw-r--r--  0 user group        10 Jan 01 12:00 ../escape.txt',
        ),
        throwsA(isA<ForbiddenError>()),
      );
    });

    test('rejects raw single-stream .gz/.bz2/.xz and enforces post-extraction quotas', () async {
      for (final extension in <String>['.gz', '.bz2', '.xz']) {
        final rawFile = File(path.join(tempDirectory.path, 'bomb$extension'))
          ..writeAsBytesSync(<int>[0, 1, 2]);
        final target = Directory(
          path.join(tempDirectory.path, 'out$extension'),
        );
        await expectLater(
          extractor.extract(rawFile, target),
          throwsA(isA<UnsupportedMediaTypeError>()),
        );
        await expectLater(
          extractor.extractExternalArchive(rawFile, target),
          throwsA(isA<UnsupportedMediaTypeError>()),
        );
      }

      final extractedDir = Directory(path.join(tempDirectory.path, 'verified'))
        ..createSync(recursive: true);
      File(path.join(extractedDir.path, 'a.bin'))
          .writeAsBytesSync(List<int>.filled(60, 1));
      File(path.join(extractedDir.path, 'b.bin'))
          .writeAsBytesSync(List<int>.filled(60, 2));

      await expectLater(
        ArchiveExtractor.verifyExtractedTreeForTesting(
          extractedDir,
          quotas: const ArchiveQuotas(maxFiles: 1),
        ),
        throwsA(isA<UpstreamError>()),
      );
      await expectLater(
        ArchiveExtractor.verifyExtractedTreeForTesting(
          extractedDir,
          quotas: const ArchiveQuotas(maxUncompressedBytes: 100),
        ),
        throwsA(isA<UpstreamError>()),
      );
    });

    test(
      'runCommandWithTimeout handles invalid UTF-8, output caps, and timeouts',
      () async {
        final scriptDir = Directory(path.join(tempDirectory.path, 'scripts'))
          ..createSync(recursive: true);
        final invalidUtf8Script =
            File(path.join(scriptDir.path, 'shift_jis.dart'))
              ..writeAsStringSync(
                "import 'dart:io';\n"
                'void main() { stdout.add([0x82, 0xa0, 0x20, 0x6f, 0x6b]); }\n',
              );
        final decoded = await ArchiveExtractor.runCommandWithTimeoutForTesting(
          Platform.resolvedExecutable,
          <String>[invalidUtf8Script.path],
          timeout: const Duration(seconds: 10),
          operation: 'invalid UTF-8 test',
        );
        expect(decoded, contains('ok'));

        final noisyStdoutScript =
            File(path.join(scriptDir.path, 'noisy_stdout.dart'))
              ..writeAsStringSync(
                "import 'dart:io';\n"
                'void main() { stdout.add(List<int>.filled(4096, 65)); }\n',
              );
        await expectLater(
          ArchiveExtractor.runCommandWithTimeoutForTesting(
            Platform.resolvedExecutable,
            <String>[noisyStdoutScript.path],
            timeout: const Duration(seconds: 10),
            operation: 'stdout cap test',
            maxOutputBytes: 512,
          ),
          throwsA(isA<UpstreamError>()),
        );

        final noisyStderrScript =
            File(path.join(scriptDir.path, 'noisy_stderr.dart'))
              ..writeAsStringSync(
                "import 'dart:io';\n"
                'void main() { stderr.add(List<int>.filled(4096, 66)); }\n',
              );
        await expectLater(
          ArchiveExtractor.runCommandWithTimeoutForTesting(
            Platform.resolvedExecutable,
            <String>[noisyStderrScript.path],
            timeout: const Duration(seconds: 10),
            operation: 'stderr cap test',
            maxOutputBytes: 512,
          ),
          throwsA(isA<UpstreamError>()),
        );

        final slowScript = File(path.join(scriptDir.path, 'slow.dart'))
          ..writeAsStringSync(
            "import 'dart:io';\n"
            'Future<void> main() async { await Future<void>.delayed(const Duration(seconds: 10)); }\n',
          );
        await expectLater(
          ArchiveExtractor.runCommandWithTimeoutForTesting(
            Platform.resolvedExecutable,
            <String>[slowScript.path],
            timeout: const Duration(milliseconds: 200),
            operation: 'timeout test',
          ),
          throwsA(isA<UpstreamError>()),
        );
      },
    );

    test(
      'extractExternalArchive works with real 7zz/7z binary when installed',
      () async {
        final sevenZip = _locateExecutable(<String>['7zz', '7z']);
        if (sevenZip == null) {
          markTestSkipped('7zz/7z is not installed on this host.');
          return;
        }

        final sourceDir = Directory(path.join(tempDirectory.path, 'src_7z'))
          ..createSync(recursive: true);
        File(path.join(sourceDir.path, 'page1.txt'))
            .writeAsStringSync('hello7z');
        final archiveFile = File(path.join(tempDirectory.path, 'sample.7z'));
        final createResult = Process.runSync(sevenZip, <String>[
          'a',
          archiveFile.path,
          path.join(sourceDir.path, 'page1.txt'),
        ]);
        expect(createResult.exitCode, 0, reason: '${createResult.stderr}');

        final outDir = Directory(path.join(tempDirectory.path, 'out_7z'));
        await extractor.extractExternalArchive(archiveFile, outDir);
        expect(
          File(path.join(outDir.path, 'page1.txt')).readAsStringSync(),
          'hello7z',
        );

        final quotaOutDir = Directory(
          path.join(tempDirectory.path, 'out_7z_quota'),
        );
        await expectLater(
          extractor.extractExternalArchive(
            archiveFile,
            quotaOutDir,
            quotas: const ArchiveQuotas(maxUncompressedBytes: 2),
          ),
          throwsA(isA<UpstreamError>()),
        );
      },
    );

    test(
      'extractExternalArchive works with real bsdtar binary when installed',
      () async {
        final bsdtar = _locateExecutable(<String>['bsdtar']);
        if (bsdtar == null) {
          markTestSkipped('bsdtar is not installed on this host.');
          return;
        }

        final sourceDir = Directory(path.join(tempDirectory.path, 'src_tar'))
          ..createSync(recursive: true);
        File(path.join(sourceDir.path, 'track1.txt'))
            .writeAsStringSync('hellotar');
        final archiveFile = File(path.join(tempDirectory.path, 'sample.tar'));
        final createResult = Process.runSync(bsdtar, <String>[
          '-cf',
          archiveFile.path,
          '-C',
          sourceDir.path,
          'track1.txt',
        ]);
        expect(createResult.exitCode, 0, reason: '${createResult.stderr}');

        final outDir = Directory(path.join(tempDirectory.path, 'out_tar'));
        await extractor.extract(archiveFile, outDir);
        expect(
          File(path.join(outDir.path, 'track1.txt')).readAsStringSync(),
          'hellotar',
        );

        final tarGzFile = File(path.join(tempDirectory.path, 'sample.tar.gz'));
        final createGzResult = Process.runSync(bsdtar, <String>[
          '-czf',
          tarGzFile.path,
          '-C',
          sourceDir.path,
          'track1.txt',
        ]);
        expect(createGzResult.exitCode, 0, reason: '${createGzResult.stderr}');

        final outGzDir = Directory(path.join(tempDirectory.path, 'out_tar_gz'));
        await extractor.extract(tarGzFile, outGzDir);
        expect(
          File(path.join(outGzDir.path, 'track1.txt')).readAsStringSync(),
          'hellotar',
        );

        final quotaOutGzDir = Directory(
          path.join(tempDirectory.path, 'out_tar_gz_quota'),
        );
        await expectLater(
          extractor.extract(
            tarGzFile,
            quotaOutGzDir,
            quotas: const ArchiveQuotas(maxUncompressedBytes: 2),
          ),
          throwsA(isA<UpstreamError>()),
        );
      },
    );

    test('rejects signed 64-bit integer overflow in 7zz and bsdtar preflight quotas', () {
      const overflowSevenZip = '''
----------
Path = small.txt
Folder = -
Size = 1

Path = bomb.bin
Folder = -
Size = 9223372036854775807
''';
      expect(
        () => ArchiveExtractor.parseSevenZipSltOutput(overflowSevenZip),
        throwsA(isA<UpstreamError>()),
      );

      const overflowBsdtar = '''
-rw-r--r--  0 user group 1 Jan 01 00:00 small.txt
-rw-r--r--  0 user group 9223372036854775807 Jan 01 00:00 bomb.bin
''';
      expect(
        () => ArchiveExtractor.parseBsdtarVerboseOutput(overflowBsdtar),
        throwsA(isA<UpstreamError>()),
      );
    });
  });
}

final class _SyntheticZipEntry {
  const _SyntheticZipEntry({
    required this.filename,
    required this.payload,
    required this.uncompressedSize,
    this.compressionMethod = 0,
    this.versionMadeBy = 0x0314,
    this.externalFileAttributes = 0x81A40000,
  });

  final String filename;
  final List<int> payload;
  final int uncompressedSize;
  final int compressionMethod;
  final int versionMadeBy;
  final int externalFileAttributes;
}

Uint8List _buildSyntheticZip(List<_SyntheticZipEntry> entries) {
  final buffer = BytesBuilder(copy: false);
  final centralDirectory = BytesBuilder(copy: false);

  for (final entry in entries) {
    final nameBytes = utf8.encode(entry.filename);
    final localOffset = buffer.length;

    final localHeader = ByteData(30)
      ..setUint32(0, 0x04034B50, Endian.little)
      ..setUint16(4, 20, Endian.little)
      ..setUint16(6, 0, Endian.little)
      ..setUint16(8, entry.compressionMethod, Endian.little)
      ..setUint16(10, 0, Endian.little)
      ..setUint16(12, 0, Endian.little)
      ..setUint32(14, 0, Endian.little)
      ..setUint32(18, entry.payload.length, Endian.little)
      ..setUint32(22, entry.uncompressedSize, Endian.little)
      ..setUint16(26, nameBytes.length, Endian.little)
      ..setUint16(28, 0, Endian.little);
    buffer.add(localHeader.buffer.asUint8List());
    buffer.add(nameBytes);
    buffer.add(entry.payload);

    final cdHeader = ByteData(46)
      ..setUint32(0, 0x02014B50, Endian.little)
      ..setUint16(4, entry.versionMadeBy, Endian.little)
      ..setUint16(6, 20, Endian.little)
      ..setUint16(8, 0, Endian.little)
      ..setUint16(10, entry.compressionMethod, Endian.little)
      ..setUint16(12, 0, Endian.little)
      ..setUint16(14, 0, Endian.little)
      ..setUint32(16, 0, Endian.little)
      ..setUint32(20, entry.payload.length, Endian.little)
      ..setUint32(24, entry.uncompressedSize, Endian.little)
      ..setUint16(28, nameBytes.length, Endian.little)
      ..setUint16(30, 0, Endian.little)
      ..setUint16(32, 0, Endian.little)
      ..setUint16(34, 0, Endian.little)
      ..setUint16(36, 0, Endian.little)
      ..setUint32(38, entry.externalFileAttributes, Endian.little)
      ..setUint32(42, localOffset, Endian.little);
    centralDirectory.add(cdHeader.buffer.asUint8List());
    centralDirectory.add(nameBytes);
  }

  final cdOffset = buffer.length;
  final cdBytes = centralDirectory.takeBytes();
  buffer.add(cdBytes);

  final eocd = ByteData(22)
    ..setUint32(0, 0x06054B50, Endian.little)
    ..setUint16(4, 0, Endian.little)
    ..setUint16(6, 0, Endian.little)
    ..setUint16(8, entries.length, Endian.little)
    ..setUint16(10, entries.length, Endian.little)
    ..setUint32(12, cdBytes.length, Endian.little)
    ..setUint32(16, cdOffset, Endian.little)
    ..setUint16(20, 0, Endian.little);
  buffer.add(eocd.buffer.asUint8List());

  return buffer.takeBytes();
}

String? _locateExecutable(List<String> candidates) {
  final lookupCommand = Platform.isWindows ? 'where' : 'which';
  for (final candidate in candidates) {
    try {
      final result = Process.runSync(lookupCommand, <String>[candidate]);
      if (result.exitCode == 0) {
        final firstLine = (result.stdout as String)
            .split(RegExp(r'\r?\n'))
            .map((line) => line.trim())
            .firstWhere((line) => line.isNotEmpty, orElse: () => '');
        if (firstLine.isNotEmpty) {
          return firstLine;
        }
      }
    } on ProcessException {
      continue;
    }
  }
  return null;
}
