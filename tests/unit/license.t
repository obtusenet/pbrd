# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use File::Find;

# every file carries the licence header in its first five lines, except files whose
# format has no comments: captured command output, the licence itself, port data
my $top = "$FindBin::Bin/../..";
my @exempt = (qr{\Atests/unit/data/.*\.txt\z}, qr{\ALICENSE\z}, qr{/distinfo\z}, qr{/pkg/(?:DESCR|README|PLIST)\z});
my @files;
find({ no_chdir => 1, wanted => sub {
	my $r = $File::Find::name =~ s{\A\Q$top\E/?}{}r;
	if (-d $_) { $File::Find::prune = 1 if $r =~ m{\A(?:\.git|dist)\z}; return }
	push @files, $r unless grep { $r =~ $_ } @exempt;
} }, $top);
ok(@files > 30, scalar(@files) . ' files checked');
for my $f (sort @files) {
	open(my $fh, '<', "$top/$f") or die "$f: $!";
	my $head = join '', grep { defined } map { scalar <$fh> } 1 .. 5;
	ok($head =~ /SPDX-License-Identifier: MIT/ && $head =~ /Copyright \(c\) 2026 Obtuse Networking LLC/, "licence header: $f");
}
done_testing;
