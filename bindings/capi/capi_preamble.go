// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package main

// The C side of the adapter that does not belong to a file with an export.
//
// A file that carries an //export directive may only declare things in its
// preamble: the preamble is copied into two C files, and a definition would
// end up in both. The one definition this adapter needs therefore lives here.
//
// The comment right below is the preamble. It starts after a blank line on
// purpose: cgo reads every comment line above the import as C.

// #include <stdint.h>
// #include <stdlib.h>
//
// typedef void (*OpenIM_EventHandler)(int32_t event, const char* payload, void* userData);
//
// void openim_deliver(OpenIM_EventHandler handler, int32_t event, const char* payload, void* userData) {
// 	if (handler != NULL) {
// 		handler(event, payload, userData);
// 	}
// }
import "C"