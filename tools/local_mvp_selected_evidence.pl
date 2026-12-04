#!/usr/bin/perl
# LOCAL-M1 selected-input candidate collection. OS Perl only, no candidate
# Python/Pipenv/Go/Git execution, no install/download, no approval generation.
# This reads only the already selected tool trees and known startup paths.
use strict;
use warnings;
use Cwd qw(realpath);
use Digest::SHA qw(sha256_hex);
use File::Basename qw(dirname basename);
use File::Find ();
use Fcntl qw(:DEFAULT :mode);
use JSON::PP ();
use POSIX ();

my $BASE = '/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14';
my $PIPENV = '/opt/homebrew/Cellar/pipenv/2026.7.1/libexec';
my $INPUT = 'd0e7078e07e6e8b3b673eff238382d29e506d0d46fa965d0e0135093bfd1a075';
my $STDLIB = '345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24';
my $STDLINKS = 'cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e';
my $PEHASH = 'd648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329';
my $PELINKS = '5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d';

sub reject { die "BLOCKED_SELECTED_CANDIDATE_$_[0]\n"; }
sub safe_path {
    my ($p) = @_;
    return defined($p) && $p =~ m{\A/} && $p !~ /[\x00\r\n\t]/
        && $p !~ m{(?:/\.{1,2}(?:/|$)|//)};
}
sub selected_path {
    my ($p) = @_;
    return safe_path($p) && $p =~ m{\A(?:/opt/homebrew/(?:Cellar/|opt/|lib/python3\.14/site-packages(?:/|$))|/Library/Python/3\.14/site-packages(?:/|$)|/Library/Developer/CommandLineTools/usr/|/Applications/Xcode\.app/Contents/Developer/usr/)};
}
sub hash_file {
    my ($p) = @_;
    open my $f, '<:raw', $p or reject('FILE_READ');
    my $d = Digest::SHA->new(256)->addfile($f)->hexdigest;
    close $f or reject('FILE_READ');
    return $d;
}
sub read_bytes {
    my ($p, $limit) = @_;
    reject('FILE_READ') unless -f $p && !-l $p && (-s $p) <= $limit;
    open my $f, '<:raw', $p or reject('FILE_READ');
    local $/;
    my $v = <$f>;
    close $f or reject('FILE_READ');
    return defined($v) ? $v : '';
}
sub private_dir {
    my ($p, $uid) = @_;
    my @s = lstat($p);
    return safe_path($p) && @s && S_ISDIR($s[2])
        && realpath($p) eq $p && $s[4] == $uid && ($s[2] & 0777) == 0700;
}
sub private_file {
    my ($p, $uid, $digest) = @_;
    my @s = lstat($p);
    return @s && S_ISREG($s[2]) && $s[3] == 1 && $s[4] == $uid
        && ($s[2] & 0777) == 0600 && realpath($p) eq $p && hash_file($p) eq $digest;
}
sub emit {
    my ($p, $content) = @_;
    sysopen my $f, $p, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600 or reject('OUTPUT_EXISTS');
    binmode $f;
    print {$f} $content or reject('OUTPUT_WRITE');
    close $f or reject('OUTPUT_WRITE');
}
sub probe {
    my (@argv) = @_;
    open my $f, '-|', @argv or reject('OS_PROBE');
    local $/;
    my $v = <$f>;
    close $f or reject('OS_PROBE');
    return defined($v) ? $v : '';
}
sub read_at {
    my ($f, $offset, $length) = @_;
    seek($f, $offset, 0) or reject('MACHO_OFFSET');
    my $b = '';
    read($f, $b, $length) == $length or reject('MACHO_LENGTH');
    return $b;
}

# Direct Mach-O load-command observations, not dyld resolution or runtime
# closure. No target executable is launched. Only arm64 thin/fat slices.
sub macho_loads {
    my ($p) = @_;
    open my $f, '<:raw', $p or reject('MACHO_READ');
    my $size = -s $f;
    return [] if $size < 8;
    my $magic = read_at($f, 0, 4);
    my $offset = 0;
    my $slice_end = $size;
    if ($magic eq "\xca\xfe\xba\xbe" || $magic eq "\xca\xfe\xba\xbf") {
        my $wide = $magic eq "\xca\xfe\xba\xbf";
        my $count = unpack('N', read_at($f, 4, 4));
        reject('MACHO_FAT_COUNT') unless $count > 0 && $count <= 32;
        my $row = $wide ? 32 : 20;
        my $found = 0;
        for my $i (0..$count-1) {
            my $a = read_at($f, 8 + $i*$row, $row);
            next unless unpack('N', substr($a, 0, 4)) == 0x0100000c;
            my $o = unpack($wide ? 'Q>' : 'N', substr($a, 8, $wide ? 8 : 4));
            my $n = unpack($wide ? 'Q>' : 'N', substr($a, $wide ? 16 : 12, $wide ? 8 : 4));
            reject('MACHO_SLICE') unless !$found && $n >= 32 && $o >= 8+$count*$row && $o+$n <= $size;
            $offset = $o; $slice_end = $o+$n; $found = 1;
        }
        reject('MACHO_NO_ARM64') unless $found;
    } elsif ($magic ne "\xcf\xfa\xed\xfe") {
        return [];
    }
    reject('MACHO_HEADER') unless $offset + 32 <= $slice_end;
    my @h = unpack('V8', read_at($f, $offset, 32));
    reject('MACHO_HEADER') unless $h[0] == 0xfeedfacf && $h[1] == 0x0100000c;
    my ($n, $bytes) = @h[4,5];
    reject('MACHO_COMMANDS') unless $n <= 4096 && $bytes <= 4*1024*1024
        && $offset + 32 + $bytes <= $slice_end;
    my $cmds = read_at($f, $offset+32, $bytes);
    my $i = 0;
    my @rows;
    for (1..$n) {
        reject('MACHO_COMMAND') if $i+8 > length($cmds);
        my ($kind, $len) = unpack('V2', substr($cmds, $i, 8));
        reject('MACHO_COMMAND') if $len < 8 || $i+$len > length($cmds);
        my $type = $kind & 0x7fffffff;
        if ($type == 0xc || $type == 0x18 || $type == 0x1f || $type == 0x23
                || $type == 0x20 || $type == 0x1c) {
            reject('MACHO_NAME') if $len < ($type == 0x1c ? 12 : 24);
            my $pos = unpack('V', substr($cmds, $i+8, 4));
            reject('MACHO_NAME') if $pos < ($type == 0x1c ? 12 : 24) || $pos >= $len;
            my $v = substr($cmds, $i+$pos, $len-$pos);
            reject('MACHO_NAME') unless $v =~ /\A([^\0]+)\0/;
            my $name = $1;
            reject('MACHO_NAME') if $name =~ /[\r\n\t]/;
            push @rows, [$type == 0x1c ? 'RPATH' : 'LOAD', $name];
        }
        $i += $len;
    }
    reject('MACHO_COMMAND_SIZE') unless $i == $bytes;
    close $f or reject('MACHO_READ');
    return \@rows;
}

sub main {
    reject('CONSENT') unless @_ == 2 && $_[0] eq '--collect-selected-candidate';
    my $root = $_[1];
    umask 077;
    reject('IDENTITY') unless $< == 501 && $> == 501;
    my @os = POSIX::uname();
    reject('PLATFORM') unless $os[0] eq 'Darwin' && $os[4] eq 'arm64';
    reject('PLATFORM') unless probe('/usr/bin/sw_vers','-productVersion') eq "26.6.2\n"
        && probe('/usr/bin/sw_vers','-buildVersion') eq "25G83\n";
    for my $key (keys %ENV) {
        next if $key =~ /\A(?:PATH|HOME|LC_ALL|PWD|OLDPWD|SHLVL|_)\z/;
        next if $key eq '__CF_USER_TEXT_ENCODING'
            && $ENV{$key} =~ /\A0x[0-9a-fA-F]+:(?:0x)?[0-9a-fA-F]+:(?:0x)?[0-9a-fA-F]+\z/;
        reject('AMBIENT') if length($ENV{$key});
    }
    reject('PATH') unless ($ENV{PATH}//'') eq '/usr/bin:/bin:/usr/sbin:/sbin';
    reject('ROOT') unless $root =~ m{\A/[a-zA-Z0-9_./-]+/mfg-local-m1\.[a-zA-Z0-9]+\z}
        && private_dir($root,501) && private_dir("$root/evidence",501);
    my $ev = "$root/evidence";
    my %initial = ('inputs-candidate.tsv'=>$INPUT, 'cpython_stdlib.sha256'=>$STDLIB,
                   'cpython_stdlib.links'=>$STDLINKS, 'pipenv_libexec.sha256'=>$PEHASH,
                   'pipenv_libexec.links'=>$PELINKS);
    for my $file (sort keys %initial) {
        reject('ORIGINAL_EVIDENCE') unless private_file("$ev/$file",501,$initial{$file});
    }
    my $candidate = read_bytes("$ev/inputs-candidate.tsv",16384);
    my $control = realpath(dirname(__FILE__).'/..');
    reject('CONTROL_BINDING') unless defined($control) && realpath('.') eq $control;
    for my $pair (['ROOT',$root],['CONTROL_DIRECTORY',$control],['UID','501']) {
        my ($key,$value) = @$pair;
        my @matches = $candidate =~ /^\Q$key\E\t([^\r\n]*)$/mg;
        reject('ROOT_BINDING') unless @matches == 1 && $matches[0] eq $value;
    }
    my $out = "$ev/selected-candidate";
    reject('PREVIOUS_CANDIDATE') unless mkdir($out,0700);
    my $deadline = time()+900;
    my (%files,%links,%absent,%dirs,%gaps,%names,%startup,@macho);
    my $budget = sub { reject('BUDGET') if time() >= $deadline; };
    my $add_file;
    my $observe_links = sub {
        my ($p) = @_;
        reject('PATH_SCOPE') unless selected_path($p);
        my $prefix = '';
        for my $part (split('/',substr($p,1))) {
            $prefix .= "/$part";
            next unless -l $prefix;
            if (!selected_path($prefix)) { $gaps{"LINK_OUTSIDE_SCOPE\t$prefix"}=1; next; }
            my $to = readlink($prefix);
            reject('LINK') unless defined($to) && $to !~ /[\x00\r\n\t]/;
            $links{$prefix} = $to;
        }
    };
    $add_file = sub {
        my ($p) = @_;
        $budget->();
        reject('PATH_SCOPE') unless selected_path($p);
        $observe_links->($p);
        my $real = realpath($p);
        if (!defined($real) || !selected_path($real) || !-f $real || -l $real) {
            $gaps{"FILE_UNRESOLVED\t$p"}=1; return undef;
        }
        $files{$real} //= hash_file($real);
        return $real;
    };
    my $walk = sub {
        my ($p) = @_;
        return unless -d $p;
        $observe_links->($p);
        my $real = realpath($p);
        if (!defined($real) || !selected_path($real)) {
            $gaps{"DIRECTORY_UNRESOLVED\t$p"}=1; return;
        }
        File::Find::find({no_chdir=>1, follow=>0, wanted=>sub {
            $budget->();
            my $q = $File::Find::name;
            reject('PATH_SCOPE') unless selected_path($q);
            if (-l $q) { $observe_links->($q); $add_file->($q) if -f $q; }
            elsif (-f $q) { $add_file->($q); }
            elsif (!-d $q) { $gaps{"SPECIAL_INPUT\t$q"}=1; }
        }}, $real);
    };
    my $observe_dir = sub {
        my ($p) = @_;
        $budget->();
        reject('PATH_SCOPE') unless selected_path($p);
        if (!-e $p && !-l $p) { $absent{$p}=1; return undef; }
        $observe_links->($p);
        my $real = realpath($p);
        if (!defined($real) || !selected_path($real) || !-d $real) {
            $gaps{"DIRECTORY_UNRESOLVED\t$p"}=1; return undef;
        }
        opendir my $d, $p or reject('DIRECTORY_READ');
        my @n = sort grep { $_ ne '.' && $_ ne '..' } readdir($d);
        closedir $d or reject('DIRECTORY_READ');
        reject('DIRECTORY_NAME') if grep { /[\x00\r\n\t]/ } @n;
        my $rows = join('',map { "$p/$_\n" } @n);
        $dirs{$p} = "$real\t".sha256_hex($rows);
        $names{$p} = $rows;
        for my $n (@n) {
            next unless $n =~ /\.pth\z/ || $n =~ /\A(?:sitecustomize|usercustomize)\.py\z/;
            my $f = $add_file->("$real/$n");
            next unless defined($f);
            my $raw = read_bytes($f,262144);
            if ($raw =~ /\x00/) { $gaps{"STARTUP_NON_TEXT\t$f"}=1; next; }
            $startup{$f} = $raw;
        }
        return $real;
    };
    for my $name ('cpython_stdlib.links','pipenv_libexec.links') {
        for my $p (split("\n",read_bytes("$ev/$name",65536))) {
            reject('ORIGINAL_LINK') unless selected_path($p) && -l $p;
            $observe_links->($p);
        }
    }
    my @known = ('/opt/homebrew/lib/python3.14/site-packages',
                 '/Library/Python/3.14/site-packages',
                 '/opt/homebrew/opt/certifi/lib/python3.14/site-packages',
                 '/opt/homebrew/opt/python-tk@3.14/libexec',
                 '/opt/homebrew/opt/python-gdbm@3.14/libexec');
    for my $p (@known) {
        my $real = $observe_dir->($p);
        next unless defined($real);
        if ($p =~ /python-(?:tk|gdbm)/) { $walk->($real); }
        elsif ($p =~ /certifi|site-packages/) {
            # Only the known external certifi package, not all global packages.
            $walk->("$real/certifi") if -d "$real/certifi";
            opendir my $d,$real or reject('DIRECTORY_READ');
            my @c = grep { /\Acertifi-[a-zA-Z0-9_.-]+\.dist-info\z/ } readdir($d);
            closedir $d;
            $walk->("$real/$_") for @c;
        }
    }
    for my $p ("$BASE/lib/python314.zip","$BASE/bin/python._pth","$BASE/bin/python3.14._pth",
               "$BASE/bin/pyvenv.cfg","$BASE/pyvenv.cfg") {
        if (-e $p || -l $p) { $gaps{"UNEXPECTED_BOOTSTRAP_REDIRECT\t$p"}=1; }
        else { $absent{$p}=1; }
    }
    # Record known Homebrew installation receipts, without inspecting HOME.
    for my $p ('/opt/homebrew/Cellar/python@3.14/3.14.7/INSTALL_RECEIPT.json',
               '/opt/homebrew/Cellar/pipenv/2026.7.1/INSTALL_RECEIPT.json') {
        my $real = $add_file->($p);
        $startup{$real} = read_bytes($real,262144) if defined($real);
    }
    my ($git,$git_exec);
    my $developer;
    eval { $developer = probe('/usr/bin/xcode-select','-p'); chomp($developer); 1 }
        or $gaps{'GIT_DEVELOPER_PATH_UNAVAILABLE'}=1;
    if (defined($developer) && $developer =~ m{\A(?:/Library/Developer/CommandLineTools|/Applications/Xcode\.app/Contents/Developer)\z}) {
        $git = $add_file->("$developer/usr/bin/git");
        $git_exec = $observe_dir->("$developer/usr/libexec/git-core");
        if (defined($git_exec)) {
            $observe_dir->($git_exec);
            # Actual candidate helper directory and selected local Git helpers.
            for my $n ('git-upload-pack','git-index-pack','git-unpack-objects') {
                $add_file->("$git_exec/$n") if -f "$git_exec/$n";
            }
        }
    } else { $gaps{'GIT_SELECTION_UNRESOLVED'}=1; }
    $gaps{'GIT_SELECTION_UNRESOLVED'}=1 unless defined($git) && basename($git) eq 'git' && defined($git_exec);
    # Static direct dependency metadata for the exact initial base binary,
    # framework, known stdlib extension files and selected extra binaries.
    my @queue = ("$BASE/bin/python3.14","$BASE/Python",
                 defined($git) ? ($git) : ());
    for my $row (split("\n",read_bytes("$ev/cpython_stdlib.sha256",2*1024*1024))) {
        my ($sha,$p) = split(/  /,$row,2);
        reject('STDLIB_LIST') unless $sha =~ /\A[0-9a-f]{64}\z/ && selected_path($p);
        push @queue,$p if $p =~ /\.(?:so|dylib)\z/;
    }
    push @queue,grep { /\.(?:so|dylib)\z/ } keys %files;
    my %seen;
    while (@queue) {
        $budget->();
        my $p = shift @queue;
        my $real = $add_file->($p);
        next unless defined($real) && !$seen{$real}++;
        my $rows;
        eval { $rows = macho_loads($real); 1 }
            or do { $gaps{"MACHO_METADATA_UNRESOLVED\t$real"}=1; next; };
        for my $r (@$rows) {
            my ($kind,$v) = @$r;
            my $state = 'STATIC_METADATA_ONLY';
            if ($kind eq 'LOAD') {
                if ($v =~ m{\A(?:/usr/lib/|/System/Library/)}) {
                    $state = 'OS_REFERENCE';
                } elsif (selected_path($v)) {
                    my $f = $add_file->($v);
                    if (defined($f)) { $state='DIRECT_FILE_CANDIDATE'; push @queue,$f; }
                    else { $state='UNRESOLVED'; }
                } elsif ($v =~ m{\A\@loader_path/(.+)\z}) {
                    my $f = realpath(dirname($real)."/$1");
                    if (defined($f) && selected_path($f)) {
                        $add_file->($f); push @queue,$f; $state='LOADER_RELATIVE_CANDIDATE';
                    } else { $state='UNRESOLVED'; }
                } else { $state='UNRESOLVED'; }
                $gaps{"LOADER_SELECTION_UNRESOLVED\t$real\t$v"}=1 if $state eq 'UNRESOLVED';
            }
            push @macho,join("\t",$real,$kind,$v,$state)."\n";
        }
    }
    my $uuid = probe('/usr/sbin/ioreg','-rd1','-c','IOPlatformExpertDevice');
    my @id = $uuid =~ /"IOPlatformUUID"\s*=\s*"([^"\r\n]+)"/g;
    reject('HOST_IDENTITY') unless @id == 1;
    my $host = sha256_hex($id[0]."\n");
    # Candidate filenames live only in selected-candidate/; never the
    # operative evidence paths. No approval file, no self-qualification.
    emit("$out/initialize-selected.sha256",join('',sort map { "$files{$_}  $_\n" } keys %files));
    emit("$out/initialize-selected.links",join('',map { "$_\t$links{$_}\n" } sort keys %links));
    emit("$out/initialize-selected.absent",join('',map { "$_\n" } sort keys %absent));
    emit("$out/initialize-selected.dirs",join('',map { "$_\t$dirs{$_}\n" } sort keys %dirs));
    emit("$out/directory-names.txt",join('',map { $names{$_} } sort keys %names));
    emit("$out/macho-loads.tsv",join('',sort @macho));
    emit("$out/gaps.tsv",join('',map { "$_\n" } sort keys %gaps));
    # Copy only known startup source/installation receipts into private
    # evidence; the operator must inspect before sharing, never public PR.
    my $num=0;
    my @map;
    for my $p (sort keys %startup) {
        my $name=sprintf('startup-%03d.txt',++$num);
        emit("$out/$name",$startup{$p});
        push @map,"$name\t$p\t".sha256_hex($startup{$p})."\n";
    }
    emit("$out/startup-sources.tsv",join('',@map));
    emit("$out/summary.json",JSON::PP->new->canonical->pretty->encode({
        status=>'SELECTED_INPUT_CANDIDATE_NOT_QUALIFIED', host_sha256=>$host,
        uid=>501, git_executable=>$git, git_exec_path=>$git_exec,
        file_count=>scalar(keys %files), link_count=>scalar(keys %links),
        known_directory_count=>scalar(keys %dirs), unresolved_count=>scalar(keys %gaps),
        native=>'NOT_RUN', install=>'NOT_RUN',
        scope=>'known selected tool roots; direct static Mach-O names, not runtime closure'
    }));
    print "SELECTED_CANDIDATE_DIRECTORY=$out\n";
    print "SELECTED_FILES=".scalar(keys %files)."\n";
    print "UNRESOLVED=".scalar(keys %gaps)."\n";
    print "INSTALL=NOT_RUN\nNATIVE=NOT_RUN\nSTATUS=SELECTED_INPUT_CANDIDATE_NOT_QUALIFIED\n";
    return 0;
}
unless (caller) {
    my $rc = eval { main(@ARGV) };
    if ($@) {
        # Fixed error token only; don't emit paths/contents or Perl errors.
        my ($msg) = $@ =~ /\A(BLOCKED_SELECTED_CANDIDATE_[A-Z0-9_]+)\n/;
        print STDERR (($msg || 'BLOCKED_SELECTED_CANDIDATE_PROBE_FAILURE')."\nNATIVE=NOT_RUN\n");
        exit 78;
    }
    exit $rc;
}
1;
