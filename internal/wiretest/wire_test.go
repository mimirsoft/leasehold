// SPDX-License-Identifier: Apache-2.0

// Package wiretest checks that the generated protocol code is wired correctly: the same
// handler serves the Go SDK path (Connect/gRPC, in process and over HTTP) and the plain
// HTTP+JSON path that non-Go SDKs (for example a libcurl-based C SDK) will use.
package wiretest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectinprocess"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
)

// stubService grants "granted-feature" and denies everything else. Heartbeat and
// Checkin are left unimplemented on purpose.
type stubService struct {
	leaseholdv1alphaconnect.UnimplementedLeaseServiceHandler
}

func (stubService) GetServerInfo(context.Context, *leasev1.GetServerInfoRequest) (*leasev1.GetServerInfoResponse, error) {
	return &leasev1.GetServerInfoResponse{ServerVersion: "test"}, nil
}

func (stubService) Checkout(_ context.Context, req *leasev1.CheckoutRequest) (*leasev1.CheckoutResponse, error) {
	if req.GetFeature() == "granted-feature" {
		return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_LeaseToken{
			LeaseToken: &leasev1.SignedDocument{Payload: []byte(`{"lease_id":"L1"}`), Alg: "ed25519", KeyId: "s1", Signature: []byte{1, 2, 3}},
		}}, nil
	}
	return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_Denial{Denial: &leasev1.Denial{
		Reason:  leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE,
		Holders: []*leasev1.SeatHolder{{User: "alice", Host: "ws-17"}},
	}}}, nil
}

func newServer() *connect.Server {
	s := connect.NewServer()
	leaseholdv1alphaconnect.RegisterLeaseServiceHandler(s, stubService{})
	return s
}

func checkClient(t *testing.T, client leaseholdv1alphaconnect.LeaseServiceClient) {
	t.Helper()
	ctx := context.Background()

	info, err := client.GetServerInfo(ctx, &leasev1.GetServerInfoRequest{})
	if err != nil || info.GetServerVersion() != "test" {
		t.Fatalf("GetServerInfo = %v, %v", info, err)
	}

	granted, err := client.Checkout(ctx, &leasev1.CheckoutRequest{Feature: "granted-feature", ClientNonce: []byte("n")})
	if err != nil {
		t.Fatalf("Checkout: %v", err)
	}
	if string(granted.GetLeaseToken().GetPayload()) != `{"lease_id":"L1"}` {
		t.Fatalf("lease token payload = %q", granted.GetLeaseToken().GetPayload())
	}

	denied, err := client.Checkout(ctx, &leasev1.CheckoutRequest{Feature: "other"})
	if err != nil {
		t.Fatalf("Checkout (denied): %v", err)
	}
	if d := denied.GetDenial(); d.GetReason() != leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE || d.GetHolders()[0].GetUser() != "alice" {
		t.Fatalf("denial = %v", d)
	}

	_, err = client.Heartbeat(ctx, &leasev1.HeartbeatRequest{LeaseId: "L1"})
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("Heartbeat error code = %v, want unimplemented", connect.CodeOf(err))
	}
}

func TestInProcess(t *testing.T) {
	client := leaseholdv1alphaconnect.NewLeaseServiceClient(connect.NewClient(connectinprocess.New(newServer())))
	checkClient(t, client)
}

func TestConnectOverHTTP(t *testing.T) {
	mux := http.NewServeMux()
	connecthttp.Mount(mux, newServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for name, opts := range map[string][]connecthttp.Option{
		"binary": nil,
		"json":   {connecthttp.WithProtoJSON()},
	} {
		t.Run(name, func(t *testing.T) {
			transport := connecthttp.NewTransport(srv.Client(), srv.URL, opts...)
			checkClient(t, leaseholdv1alphaconnect.NewLeaseServiceClient(connect.NewClient(transport)))
		})
	}
}

// TestPlainJSONPost is what a client without any Connect or gRPC library sends:
// an HTTP POST with a JSON body, using the protobuf JSON mapping.
func TestPlainJSONPost(t *testing.T) {
	mux := http.NewServeMux()
	connecthttp.Mount(mux, newServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	url := srv.URL + "/" + leaseholdv1alphaconnect.LeaseServiceName + "/Checkout"
	resp, err := srv.Client().Post(url, "application/json", strings.NewReader(`{"vendor":"acme","feature":"other","clientNonce":"bg=="}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var got struct {
		Denial struct {
			Reason  string `json:"reason"`
			Holders []struct {
				User string `json:"user"`
			} `json:"holders"`
		} `json:"denial"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, body)
	}
	if got.Denial.Reason != "DENIAL_REASON_ALL_SEATS_IN_USE" || got.Denial.Holders[0].User != "alice" {
		t.Fatalf("unexpected JSON response: %s", body)
	}
}
