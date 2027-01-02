// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package db_interface

// RecoverableRefusalTable is the table name under which VersionSyncModel
// stores the sequences a device refused because it could not open the message
// yet. The sync cursor must not walk over them: the engine that opens them may
// still be installed, and the cursor is the only thing that would ever ask for
// them again.
const RecoverableRefusalTable = "local_recoverable_refusal"
