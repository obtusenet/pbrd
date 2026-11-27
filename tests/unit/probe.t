# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Probe;

# fping is restarted when its next hop changes (a pf state keeps the route-to address it
# was created with, and fping keeps one ICMP id, hence one state, for its lifetime)
my $p = PBR::Probe->new(health => { engine => 'fping', interval => 2, probes => 10, timeout => 1 }, log => sub {});
my $w = { src => '100.64.1.184', hop => '100.64.1.1', targets => ['192.0.2.1'] };
my $spec = $p->_spec($w);
like($spec, qr{^/usr/local/sbin/fping -l --print-ttl -p 200 -t 200 -S 100\.64\.1\.184 192\.0\.2\.1 via 100\.64\.1\.1$}, 'fping command');
isnt($p->_spec({ %$w, hop => '100.64.1.254' }), $spec, 'new next hop: different spec (restart)');
isnt($p->_spec({ %$w, src => '100.64.1.185' }), $spec, 'new source: restart');
is($p->_spec({ %$w }), $spec, 'same: keep running');
my $q = PBR::Probe->new(health => { engine => 'fping', interval => 1, probes => 100, timeout => 1 }, log => sub {});
like($q->_spec($w), qr/-p 20 -t 20 /, 'period floor 20 ms, timeout capped at the period');

done_testing;
