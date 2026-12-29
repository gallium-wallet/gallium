#!/usr/bin/perl
# Reproducible builds; Perl with Digest::SHA only (in the build image and
# on every Mac).
#
#   repro.pl fix FILE...       right after linking (macos.sh, windows.sh):
#                              the one field each linker fills from chance
#                              or the clock, set from the file's own hash
#   repro.pl manifest PATH...  "<sha256>  <path>" per file, sorted, with
#                              code signatures left out
#
# Two clean builds of one commit differ only in that field:
# - Mach-O (macOS): the build UUID (LC_UUID). zig's linker sets it before
#   rustc strips the binary, from symbols that name rustc's temporary
#   folder, a new random name each build. It becomes the first 16 bytes
#   of the file's unsigned hash (below) with the UUID itself zeroed,
#   marked as RFC 9562 version 8. The linker's ad hoc signature is left
#   stale; sign-macos.sh signs anew.
# - PE (Windows): the link time (COFF TimeDateStamp). It becomes the first
#   4 bytes of SHA-256 over the file with the stamp zeroed, as the
#   linker's own /Brepro does; the PE checksum must be 0 (it is not used
#   for programs), else the file is refused.
#
# The unsigned hash of a 64-bit Mach-O file is SHA-256 of the file up to
# its code signature, with the fields signing sets zeroed (LC_CODE_SIGNATURE's
# offset and size, __LINKEDIT's sizes): an unsigned, ad hoc, Developer ID
# or notarized copy of one build gives the same hash. A manifest skips
# `_CodeSignature/` folders and `CodeResources` (notarization's stapled
# ticket); every other file is hashed as it is.
use strict;
use warnings;
use Digest::SHA qw(sha256 sha256_hex);
use File::Find;

sub fail { die "repro.pl: $_[0]\n" }

sub slurp {
    my ($file) = @_;
    open(my $fh, '<:raw', $file) or fail("$file: $!");
    my $data = do { local $/; <$fh> };
    close $fh;
    return $data;
}

sub put {
    my ($file, $at, $bytes) = @_;
    open(my $fh, '+<:raw', $file) or fail("$file: $!");
    seek($fh, $at, 0) or fail("$file: $!");
    print $fh $bytes or fail("$file: $!");
    close $fh or fail("$file: $!");
}

# Mach-O: (unsigned content, offset of the UUID or undef), or () if the
# data is not a 64-bit little-endian Mach-O file.
sub macho_unsigned {
    my ($file, $data) = @_;
    return () if length($data) < 32;
    my ($magic, $ncmds, $sizeofcmds) = unpack('V x12 V V', $data);
    return () if $magic != 0xfeedfacf;
    32 + $sizeofcmds <= length($data) or fail("$file: load commands past the end");
    my ($end, $uuid_at) = (length($data), undef);
    my $at = 32;
    for (1 .. $ncmds) {
        $at + 8 <= 32 + $sizeofcmds or fail("$file: load command past the table");
        my ($cmd, $size) = unpack('V V', substr($data, $at, 8));
        $size >= 8 && $at + $size <= 32 + $sizeofcmds or fail("$file: bad load command size");
        if ($cmd == 0x1b) {    # LC_UUID
            $size == 24 or fail("$file: LC_UUID of size $size");
            !defined $uuid_at or fail("$file: two LC_UUID commands");
            $uuid_at = $at + 8;
        } elsif ($cmd == 0x1d) {    # LC_CODE_SIGNATURE: dataoff, datasize
            $size == 16 or fail("$file: LC_CODE_SIGNATURE of size $size");
            my ($off) = unpack('V', substr($data, $at + 8, 4));
            $off <= length($data) or fail("$file: code signature past the end");
            $end = $off;
            substr($data, $at + 8, 8) = "\0" x 8;
        } elsif ($cmd == 0x19 && $size >= 64 && substr($data, $at + 8, 16) =~ /^__LINKEDIT\0/) {
            # LC_SEGMENT_64 __LINKEDIT: vmsize (+32) and filesize (+48)
            substr($data, $at + 32, 8) = "\0" x 8;
            substr($data, $at + 48, 8) = "\0" x 8;
        }
        $at += $size;
    }
    return (substr($data, 0, $end), $uuid_at);
}

# PE: offset of the COFF header's TimeDateStamp, or undef if not PE.
sub pe_stamp_at {
    my ($file, $data) = @_;
    return undef if length($data) < 0x40 || substr($data, 0, 2) ne 'MZ';
    my $pe = unpack('V', substr($data, 0x3c, 4));
    return undef if $pe + 24 + 68 > length($data) || substr($data, $pe, 4) ne "PE\0\0";
    my $checksum = unpack('V', substr($data, $pe + 24 + 64, 4));
    $checksum == 0 or fail("$file: has a PE checksum ($checksum)");
    return $pe + 8;
}

sub fix {
    my ($file) = @_;
    my $data = slurp($file);
    my ($content, $uuid_at) = macho_unsigned($file, $data);
    if (defined $content) {
        defined $uuid_at or fail("$file: no LC_UUID");
        substr($content, $uuid_at, 16) = "\0" x 16;
        my @u = unpack('C16', sha256($content));
        $u[6] = ($u[6] & 0x0f) | 0x80;    # version 8
        $u[8] = ($u[8] & 0x3f) | 0x80;    # RFC 9562 variant
        my $uuid = pack('C16', @u);
        put($file, $uuid_at, $uuid);
        printf "%s: build UUID %s\n", $file,
            join('-', map { unpack('H*', $_) } unpack('a4 a2 a2 a2 a6', $uuid));
        return;
    }
    my $stamp_at = pe_stamp_at($file, $data);
    defined $stamp_at or fail("$file: neither a 64-bit Mach-O nor a PE file");
    substr($data, $stamp_at, 4) = "\0" x 4;
    my $stamp = substr(sha256($data), 0, 4);
    put($file, $stamp_at, $stamp);
    printf "%s: link stamp %08x\n", $file, unpack('V', $stamp);
}

sub hash_file {
    my ($file) = @_;
    my $data = slurp($file);
    my ($content) = macho_unsigned($file, $data);
    return sha256_hex(defined $content ? $content : $data);
}

sub manifest {
    my ($root) = @_;
    -e $root or fail("$root: not found");
    if (-f $root) {
        (my $name = $root) =~ s{.*/}{};
        print hash_file($root), "  $name\n";
        return;
    }
    my @files;
    find({ no_chdir => 1, wanted => sub {
        if (-d $_ && m{/_CodeSignature$}) {
            $File::Find::prune = 1;
            return;
        }
        return if -d $_ || m{/CodeResources$} || m{/\.DS_Store$};
        -l $_ and fail("$_: a symbolic link");
        push @files, $_;
    } }, $root);
    for my $file (sort @files) {
        (my $rel = $file) =~ s{^\Q$root\E/?}{};
        print hash_file($file), "  $rel\n";
    }
}

my $usage = "usage: repro.pl fix FILE... | repro.pl manifest PATH...";
my $what = shift @ARGV // '';
@ARGV or fail($usage);
if ($what eq 'fix') {
    fix($_) for @ARGV;
} elsif ($what eq 'manifest') {
    manifest($_) for @ARGV;
} else {
    fail($usage);
}
