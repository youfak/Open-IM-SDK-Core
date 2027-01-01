// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentsecret_test

import "encoding/json"

// jsonMarshal encodes a hand-built record.
func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
