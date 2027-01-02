// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package e2eeattachment

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/api"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// HTTPTransport reaches the attachment service over the HTTP API of the
// server.
//
// It is the transport of every platform that speaks the SDK HTTP API. The
// routes require the account token, and the service decides what that account
// may do with an object.
type HTTPTransport struct{}

func (HTTPTransport) InitiateE2EEUpload(ctx context.Context, req *pbattachment.InitiateE2EEUploadReq) (*pbattachment.InitiateE2EEUploadResp, error) {
	return api.AttachmentInitiateE2EEUpload.Invoke(ctx, req)
}

func (HTTPTransport) SignE2EEUploadParts(ctx context.Context, req *pbattachment.SignE2EEUploadPartsReq) (*pbattachment.SignE2EEUploadPartsResp, error) {
	return api.AttachmentSignE2EEUploadParts.Invoke(ctx, req)
}

func (HTTPTransport) CompleteE2EEUpload(ctx context.Context, req *pbattachment.CompleteE2EEUploadReq) (*pbattachment.CompleteE2EEUploadResp, error) {
	return api.AttachmentCompleteE2EEUpload.Invoke(ctx, req)
}

func (HTTPTransport) AbortE2EEUpload(ctx context.Context, req *pbattachment.AbortE2EEUploadReq) (*pbattachment.AbortE2EEUploadResp, error) {
	return api.AttachmentAbortE2EEUpload.Invoke(ctx, req)
}

func (HTTPTransport) GetE2EEAttachmentURL(ctx context.Context, req *pbattachment.GetE2EEAttachmentURLReq) (*pbattachment.GetE2EEAttachmentURLResp, error) {
	return api.AttachmentGetE2EEAttachmentURL.Invoke(ctx, req)
}

// HTTPPartTransfer uploads one sealed part to the destination the server
// signed.
//
// A signed destination carries the object storage signature, and net/http
// embeds the whole URL in the errors it returns. No error of this type
// therefore carries a URL, a signed header or a response body.
type HTTPPartTransfer struct {
	// Client is the HTTP client. A nil one is the default client.
	Client *http.Client
}

func (t HTTPPartTransfer) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return http.DefaultClient
}

// PutPart sends exactly size bytes of body and returns the part identifier
// the object storage reported.
func (t HTTPPartTransfer) PutPart(ctx context.Context, dst SignedPart, body io.Reader, size int64) (string, error) {
	target, err := url.Parse(dst.URL)
	if err != nil {
		return "", redactSignedURLError("parse the signed part destination", err)
	}
	if len(dst.Query) > 0 {
		query := target.Query()
		for _, kv := range dst.Query {
			query[kv.Key] = append(query[kv.Key], kv.Values...)
		}
		target.RawQuery = query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), body)
	if err != nil {
		return "", redactSignedURLError("build the signed part request", err)
	}
	for _, kv := range dst.Header {
		for _, value := range kv.Values {
			request.Header.Add(kv.Key, value)
		}
	}
	request.ContentLength = size

	response, err := t.client().Do(request)
	if err != nil {
		return "", redactSignedURLError("send the signed part", err)
	}
	defer response.Body.Close()
	// The body is drained so the connection can be reused. It is never read
	// into an error: it can carry the object storage signature.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode/200 != 1 {
		return "", fmt.Errorf("e2eeattachment: the object storage refused a part with status %d", response.StatusCode)
	}
	etag := response.Header.Get("ETag")
	if etag == "" {
		return "", errors.New("e2eeattachment: the object storage returned no part identifier")
	}
	return etag, nil
}

var (
	urlInText         = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"'<>]+`)
	signedParamInText = regexp.MustCompile(`(?i)[?&][a-z0-9_.\-]*(?:signature|credential|security[-_]?token|token|secret|key)[a-z0-9_.\-]*=[^\s"'<>&]*`)
)

// redactText removes a URL and a signature bearing parameter from free text.
func redactText(s string) string {
	s = urlInText.ReplaceAllString(s, "<signed-url-redacted>")
	return signedParamInText.ReplaceAllString(s, "<signed-param-redacted>")
}

// signedURLError reports a failed part upload without ever carrying the
// signed destination.
type signedURLError struct {
	op    string
	cause error
}

func (e *signedURLError) Error() string {
	if e.cause == nil {
		return e.op + " failed"
	}
	return e.op + " failed: " + redactText(e.cause.Error())
}

func (e *signedURLError) Unwrap() error { return e.cause }

// redactSignedURLError drops every layer that carries the signed destination.
func redactSignedURLError(op string, err error) error {
	cause := err
	for i := 0; i < 8; i++ {
		var urlErr *url.Error
		if !errors.As(cause, &urlErr) || urlErr == nil {
			break
		}
		if urlErr.Err == nil || urlErr.Err == cause {
			cause = errors.New("the underlying error is unavailable")
			break
		}
		cause = urlErr.Err
	}
	return &signedURLError{op: op, cause: cause}
}
