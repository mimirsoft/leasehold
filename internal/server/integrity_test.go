// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/internal/server/config"
	"github.com/mimirsoft/leasehold/pkg/lease"
)

// copyDir copies a stopped daemon's data directory: a VM clone, a disk image, or a
// backup, depending on what the test does with it.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		info, err := e.Info()
		if err != nil {
			return err
		}
		switch {
		case e.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case !info.Mode().IsRegular():
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // test temp dir
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// cloneConfig is a config for a second daemon on a copy of cfg's data directory.
func cloneConfig(t *testing.T, cfg *config.Config) *config.Config {
	t.Helper()
	c := testConfig(t)
	c.Beacon = cfg.Beacon
	copyDir(t, cfg.DataDir, c.DataDir)
	return c
}

// witness is a client that keeps the last token it received and the certificate
// that signed it, and presents both with every checkout, as the SDK will (§8.2).
type witness struct {
	client
	cert, tok *leasev1.SignedDocument
}

func (w *witness) checkout(t *testing.T, lc leaseholdv1alphaconnect.LeaseServiceClient, feature string) *leasev1.CheckoutResponse {
	t.Helper()
	req := w.client.checkout(feature)
	req.LastToken, req.LastSessionCertificate = w.tok, w.cert
	resp, err := lc.Checkout(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if tok := resp.GetLeaseToken(); tok != nil {
		info, err := lc.GetServerInfo(context.Background(), &leasev1.GetServerInfoRequest{})
		if err != nil {
			t.Fatal(err)
		}
		w.tok, w.cert = tok, info.GetSessionCertificate()
	}
	return resp
}

func (w *witness) mustGrant(t *testing.T, lc leaseholdv1alphaconnect.LeaseServiceClient, feature string) *lease.Token {
	t.Helper()
	resp := w.checkout(t, lc, feature)
	if resp.GetDenial() != nil {
		t.Fatalf("checkout for %s denied: %v", w.user, resp.GetDenial())
	}
	var tok lease.Token
	if err := json.Unmarshal(resp.GetLeaseToken().GetPayload(), &tok); err != nil {
		t.Fatal(err)
	}
	return &tok
}

func integrity(t *testing.T, c adminv1alphaconnect.AdminServiceClient) *adminv1.ListIntegrityResponse {
	t.Helper()
	resp, err := c.ListIntegrity(context.Background(), &adminv1.ListIntegrityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetChainProblem() != "" {
		t.Errorf("event chain: %s", resp.GetChainProblem())
	}
	return resp
}

func kinds(r *adminv1.ListIntegrityResponse) string {
	var out []string
	for _, e := range r.GetEvents() {
		out = append(out, e.GetKind())
	}
	return strings.Join(out, " ")
}

// cloneEnv is a licensed daemon A and a clone B made from a copy of its data dir.
type cloneEnv struct {
	clk            *testClock
	cfgA, cfgB     *config.Config
	adminA, adminB adminv1alphaconnect.AdminServiceClient
	la, lb         leaseholdv1alphaconnect.LeaseServiceClient
	vendor         *vendor
	request        []byte
}

func newCloneEnv(t *testing.T, spec string) *cloneEnv {
	t.Helper()
	e := &cloneEnv{clk: newTestClock(issueTime.Add(time.Hour)), cfgA: testConfig(t), vendor: newVendor(t)}
	host := fixtureHost(t, "x86-baremetal-nvme")
	optsA := Options{Config: e.cfgA, Host: host, Now: e.clk.now}
	stop := startWith(t, optsA)
	e.adminA = adminclient.New(e.cfgA.AdminSocket)
	e.request = activate(t, e.adminA)
	file, _ := e.vendor.issue(e.request, "cust-1", spec)
	if _, err := install(e.adminA, file, e.vendor.pub("cust-1")); err != nil {
		t.Fatal(err)
	}
	stop()

	e.cfgB = cloneConfig(t, e.cfgA)
	startWith(t, optsA)
	startWith(t, Options{Config: e.cfgB, Host: host, Now: e.clk.now})
	e.adminB = adminclient.New(e.cfgB.AdminSocket)
	var pa, pb peer
	e.la = leaseClient(clientAddr(t, e.cfgA.AdminSocket), &pa)
	e.lb = leaseClient(clientAddr(t, e.cfgB.AdminSocket), &pb)
	ta := verifyServer(t, e.la, &pa, e.vendor.pub("cust-1"), e.clk.now())
	tb := verifyServer(t, e.lb, &pb, e.vendor.pub("cust-1"), e.clk.now())
	if !ta.instanceKey.Equal(tb.instanceKey) {
		t.Fatal("the clone should have the same identity as the original")
	}
	return e
}

func TestCloneDetectedByWitness(t *testing.T) {
	e := newCloneEnv(t, leaseSpec)
	// Both copies grant seats: their chains diverge from the copy point on.
	others := &witness{client: newClient("office")}
	for range 3 {
		others.mustGrant(t, e.lb, "viewer")
	}
	roamer := &witness{client: newClient("roamer")}
	ta := roamer.mustGrant(t, e.la, "viewer")
	roamer.mustGrant(t, e.la, "viewer") // A's own token back to A: consistent
	if r := integrity(t, e.adminA); len(r.GetEvents()) != 0 {
		t.Fatalf("findings on A from its own token: %v", r.GetEvents())
	}

	// The roamer moves to B with A's token. B has an event at that seq, with another head.
	evidence := roamer.tok
	evidenceCert := roamer.cert
	roamer.mustGrant(t, e.lb, "viewer") // under on_fork: warn, seats keep working
	rb := integrity(t, e.adminB)
	if kinds(rb) != violationFork || !strings.Contains(rb.GetEvents()[0].GetDetail(), fmt.Sprintf("event %d", ta.Chain.Seq+1)) {
		t.Fatalf("B's findings: %v", rb.GetEvents())
	}
	// The same evidence again is the same finding.
	req := newClient("again").checkout("viewer")
	req.LastToken, req.LastSessionCertificate = evidence, evidenceCert
	if _, err := e.lb.Checkout(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if n := len(integrity(t, e.adminB).GetEvents()); n != 1 {
		t.Errorf("repeated evidence recorded %d times", n)
	}

	// Back to A with B's token, from beyond A's chain: A sees a copy that moved ahead.
	roamer.mustGrant(t, e.la, "viewer")
	if k := kinds(integrity(t, e.adminA)); k != violationRollback {
		t.Errorf("A's findings: %q", k)
	}

	st := status(t, e.adminB)
	if st.GetIntegrityViolations() != 1 || st.GetIntegrityUnacknowledged() != 1 || st.GetChainSeq() == 0 {
		t.Errorf("status: violations %d, unacknowledged %d, chain %d", st.GetIntegrityViolations(), st.GetIntegrityUnacknowledged(), st.GetChainSeq())
	}
	if _, err := e.adminB.AckIntegrity(context.Background(), &adminv1.AckIntegrityRequest{}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("ack without a reason: %v", err)
	}
	ack, err := e.adminB.AckIntegrity(context.Background(), &adminv1.AckIntegrityRequest{Reason: "DR test: standby VM started from a copy"})
	if err != nil || len(ack.GetAcknowledged()) != 1 {
		t.Fatalf("ack = %v, %v", ack, err)
	}
	if _, err := e.adminB.AckIntegrity(context.Background(), &adminv1.AckIntegrityRequest{Reason: "again"}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("second ack: %v", err)
	}
	rb = integrity(t, e.adminB)
	if rb.GetEvents()[0].GetAckReason() == "" || status(t, e.adminB).GetIntegrityUnacknowledged() != 0 {
		t.Errorf("after ack: %v", rb.GetEvents())
	}
}

func TestRollbackDetected(t *testing.T) {
	cfg := testConfig(t)
	clk := newTestClock(issueTime.Add(time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	_, stop := startLicensed(t, opts)
	stop()
	backup := filepath.Join(t.TempDir(), "backup")
	copyDir(t, cfg.DataDir, backup)

	stop = startWith(t, opts)
	var p peer
	w := &witness{client: newClient("alice")}
	w.mustGrant(t, leaseClient(clientAddr(t, cfg.AdminSocket), &p), "viewer")
	stop()

	// Restore the backup over the data directory, as after a disk failure.
	if err := os.RemoveAll(cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	copyDir(t, backup, cfg.DataDir)
	startWith(t, opts)
	admin := adminclient.New(cfg.AdminSocket)
	w.mustGrant(t, leaseClient(clientAddr(t, cfg.AdminSocket), &p), "viewer")
	r := integrity(t, admin)
	if kinds(r) != violationRollback || !strings.Contains(r.GetEvents()[0].GetDetail(), "restored from an older copy") {
		t.Fatalf("findings: %v", r.GetEvents())
	}
}

func TestOnForkDeny(t *testing.T) {
	spec := leaseSpec + "on_fork: deny\n"
	e := newCloneEnv(t, spec)
	alice := &witness{client: newClient("alice")}
	bob := &witness{client: newClient("bob")}
	bob.mustGrant(t, e.lb, "solver-pro")
	bobLease := &lease.Token{LeaseID: mustTokenField(t, bob.tok).LeaseID}
	bob.mustGrant(t, e.lb, "viewer")
	aliceLease := alice.mustGrant(t, e.la, "solver-pro")

	// Alice brings A's token to B: B finds the fork and refuses this very checkout.
	resp := alice.checkout(t, e.lb, "viewer")
	den := resp.GetDenial()
	if den.GetReason() != leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE || !strings.Contains(den.GetDetail(), "integrity violation") {
		t.Fatalf("checkout after the fork: %v", resp)
	}
	if hb := heartbeat(t, e.lb, bobLease, bob.nonce); hb.GetDenial().GetReason() != leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE {
		t.Errorf("B renewed a lease after the fork: %v", hb)
	}
	// A hasn't seen evidence, so it keeps serving.
	if hb := heartbeat(t, e.la, aliceLease, alice.nonce); hb.GetLeaseToken() == nil {
		t.Errorf("A refused a renewal: %v", hb)
	}

	// Acknowledging doesn't lift deny; a license issued after the finding does.
	if _, err := e.adminB.AckIntegrity(context.Background(), &adminv1.AckIntegrityRequest{Reason: "investigating"}); err != nil {
		t.Fatal(err)
	}
	if resp := bob.checkout(t, e.lb, "viewer"); resp.GetDenial() == nil {
		t.Fatal("ack lifted on_fork: deny")
	}
	e.clk.add(time.Minute)
	file, _ := e.vendor.issueAt(e.request, "cust-1", spec, e.clk.now())
	e.clk.add(time.Minute)
	if _, err := install(e.adminB, file, ""); err != nil {
		t.Fatal(err)
	}
	if resp := bob.checkout(t, e.lb, "viewer"); resp.GetDenial() != nil {
		t.Fatalf("new license still denied: %v", resp.GetDenial())
	}
	var inactive int
	for _, l := range listLicenses(t, e.adminB) {
		if !l.GetActive() {
			inactive++
			if !strings.Contains(l.GetInactiveReason(), "on_fork: deny") {
				t.Errorf("inactive reason: %s", l.GetInactiveReason())
			}
		}
	}
	if inactive != 1 {
		t.Errorf("%d inactive licenses, want the old one only", inactive)
	}
}

func mustTokenField(t *testing.T, d *leasev1.SignedDocument) *lease.Token {
	t.Helper()
	var tok lease.Token
	if err := json.Unmarshal(d.GetPayload(), &tok); err != nil {
		t.Fatal(err)
	}
	return &tok
}

// TestEvidenceIgnored: what doesn't verify against this instance is no evidence, and no
// reason to refuse the checkout either.
func TestEvidenceIgnored(t *testing.T) {
	cfg := testConfig(t)
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime.Add(time.Hour))}
	startLicensed(t, opts)
	var p peer
	lc := leaseClient(clientAddr(t, cfg.AdminSocket), &p)
	own := &witness{client: newClient("alice")}
	own.mustGrant(t, lc, "viewer")

	// Another server's genuine pair: a different instance key.
	otherCfg := testConfig(t)
	startLicensed(t, Options{Config: otherCfg, Host: fixtureHost(t, "x86-sata-lvm-luks"), Now: clock(issueTime.Add(time.Hour))})
	var op peer
	other := &witness{client: newClient("bob")}
	other.mustGrant(t, leaseClient(clientAddr(t, otherCfg.AdminSocket), &op), "viewer")

	tampered := proto.CloneOf(own.tok)
	tampered.Signature[0] ^= 1
	for name, ev := range map[string][2]*leasev1.SignedDocument{
		"another server's pair":     {other.cert, other.tok},
		"our cert, their token":     {own.cert, other.tok},
		"tampered token":            {own.cert, tampered},
		"token without certificate": {nil, own.tok},
		"certificate as the token":  {own.cert, own.cert},
		"garbage":                   {{Payload: []byte("{}")}, {Payload: []byte("x")}},
	} {
		req := newClient("carol").checkout("viewer")
		req.LastSessionCertificate, req.LastToken = ev[0], ev[1]
		resp, err := lc.Checkout(context.Background(), req)
		if err != nil || resp.GetLeaseToken() == nil {
			t.Errorf("%s: checkout = %v, %v", name, resp, err)
		}
	}
	if r := integrity(t, adminclient.New(cfg.AdminSocket)); len(r.GetEvents()) != 0 {
		t.Errorf("findings from non-evidence: %v", r.GetEvents())
	}
}

func TestBeaconVerification(t *testing.T) {
	ctx := context.Background()
	host := fixtureHost(t, "x86-baremetal-nvme")
	clk := newTestClock(issueTime)
	cfgA := testConfig(t)
	_ = newDaemon(t, Options{Config: cfgA, Host: host, Now: clk.now}).Close() // creates the instance key
	cfgB := cloneConfig(t, cfgA)

	a := newDaemon(t, Options{Config: cfgA, Host: host, Now: clk.now})
	if msg, err := a.makeBeacon(); msg != nil || err != nil {
		t.Fatalf("beacon without a session: %q, %v", msg, err)
	}
	if err := a.rotateSession(ctx); err != nil {
		t.Fatal(err)
	}
	msg, err := a.makeBeacon()
	if err != nil || len(msg) > beaconMaxSize {
		t.Fatalf("makeBeacon: %d bytes, %v", len(msg), err)
	}
	if _, err := a.parseBeacon(msg); !errors.Is(err, errNotClone) {
		t.Errorf("own beacon: %v", err)
	}

	// B started before A sent: a clone, running now.
	b := newDaemon(t, Options{Config: cfgB, Host: host, Now: clk.now})
	clk.add(time.Second)
	msg, _ = a.makeBeacon()
	p, err := b.parseBeacon(msg)
	if err != nil || p.BootNonce != a.bootNonce {
		t.Fatalf("clone beacon: %+v, %v", p, err)
	}

	// An unrelated server's beacons are not evidence, and it ignores ours.
	other := newDaemon(t, Options{Config: testConfig(t), Host: fixtureHost(t, "x86-sata-lvm-luks"), Now: clk.now})
	if err := other.rotateSession(ctx); err != nil {
		t.Fatal(err)
	}
	otherMsg, _ := other.makeBeacon()
	if _, err := other.parseBeacon(msg); !errors.Is(err, errNotClone) {
		t.Errorf("unrelated server took our beacon: %v", err)
	}
	if _, err := b.parseBeacon(otherMsg); !errors.Is(err, errNotClone) {
		t.Errorf("clone took an unrelated beacon: %v", err)
	}

	// Forgeries: a tampered signature, and a beacon signed by another session key under
	// our genuine certificate.
	var m beaconMessage
	_ = json.Unmarshal(msg, &m)
	m.Beacon.Signature[0] ^= 1
	bad, _ := json.Marshal(m)
	if _, err := b.parseBeacon(bad); !errors.Is(err, errNotClone) {
		t.Errorf("tampered beacon: %v", err)
	}
	var om beaconMessage
	_ = json.Unmarshal(otherMsg, &om)
	_ = json.Unmarshal(msg, &m)
	m.Beacon = om.Beacon
	bad, _ = json.Marshal(m)
	if _, err := b.parseBeacon(bad); !errors.Is(err, errNotClone) {
		t.Errorf("beacon signed by another session: %v", err)
	}
	if _, err := b.parseBeacon(append(msg, make([]byte, beaconMaxSize)...)); !errors.Is(err, errNotClone) {
		t.Errorf("oversized: %v", err)
	}

	// A recorded beacon replayed to a daemon started after it was sent, or later. (The
	// clock only moves forward: setting it back wouldn't move the daemons' verified time.)
	_ = b.Close()
	clk.add(time.Second)
	b = newDaemon(t, Options{Config: cfgB, Host: host, Now: clk.now})
	if _, err := b.parseBeacon(msg); !errors.Is(err, errNotClone) {
		t.Errorf("beacon from before this boot: %v", err)
	}
	clk.add(3 * time.Minute)
	if _, err := b.parseBeacon(msg); !errors.Is(err, errNotClone) {
		t.Errorf("stale beacon: %v", err)
	}

	msg, _ = a.makeBeacon()
	b.handleBeacon(ctx, msg, "192.0.2.7")
	b.handleBeacon(ctx, msg, "192.0.2.7")
	vs, err := b.store.Violations(ctx)
	if err != nil || len(vs) != 1 || vs[0].Kind != violationClone || !strings.Contains(vs[0].Detail, "192.0.2.7") {
		t.Fatalf("violations: %+v, %v", vs, err)
	}
}

// multicastWorks reports whether this environment delivers multicast to itself.
func multicastWorks(t *testing.T, addr *net.UDPAddr) bool {
	t.Helper()
	rx, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		t.Logf("no multicast: %v", err)
		return false
	}
	defer rx.Close() //nolint:errcheck // probe
	tx, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Logf("no multicast: %v", err)
		return false
	}
	defer tx.Close() //nolint:errcheck // probe
	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	for range 3 {
		if _, err := tx.Write([]byte("probe")); err != nil {
			t.Logf("no multicast: %v", err)
			return false
		}
		if _, _, err := rx.ReadFromUDP(buf); err == nil {
			return true
		}
	}
	return false
}

func TestBeaconMulticast(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()
	group := &net.UDPAddr{IP: net.ParseIP(config.DefaultBeaconGroup), Port: port}
	if !multicastWorks(t, group) {
		t.Skip("multicast loopback is unavailable in this environment")
	}

	host := fixtureHost(t, "x86-baremetal-nvme")
	cfgA := testConfig(t)
	cfgA.Beacon = group.String()
	stop := startWith(t, Options{Config: cfgA, Host: host, BeaconInterval: 50 * time.Millisecond})
	stop()
	cfgB := cloneConfig(t, cfgA)
	startWith(t, Options{Config: cfgA, Host: host, BeaconInterval: 50 * time.Millisecond})
	startWith(t, Options{Config: cfgB, Host: host, BeaconInterval: 50 * time.Millisecond})
	a, b := adminclient.New(cfgA.AdminSocket), adminclient.New(cfgB.AdminSocket)

	deadline := time.Now().Add(10 * time.Second)
	for {
		sa, sb := status(t, a), status(t, b)
		if sa.GetIntegrityViolations() == 1 && sb.GetIntegrityViolations() == 1 {
			if sa.GetBeacon() != "multicast "+group.String() {
				t.Errorf("beacon state %q", sa.GetBeacon())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("clones didn't find each other: A %d, B %d findings (beacon %q)",
				sa.GetIntegrityViolations(), sb.GetIntegrityViolations(), sa.GetBeacon())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if k := kinds(integrity(t, a)); k != violationClone {
		t.Errorf("A's findings: %q", k)
	}
}
