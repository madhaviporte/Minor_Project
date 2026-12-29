import { useState } from "react";

import UploadPanel from "../components/UploadPanel";
import FileManager from "../components/FileManager";
import Icon from "../components/Icon";

/**
 * "Upload Files" page.
 *
 * The upload card is the same component the dashboard uses, so every existing
 * feature (SFS1 password upload, SFS2 key upload, progress, errors, uploading
 * an .sfs file that is already on the device) works exactly as before.
 */
function UploadPage() {
    const [refreshToken, setRefreshToken] = useState(0);

    return (
        <>
            <section className="page-head">
                <h1>Upload files</h1>
                <p>
                    Your browser encrypts the file before sending anything. The
                    server receives only the encrypted <code>.sfs</code> copy and
                    the display details, never the file itself or the password.
                </p>
            </section>

            <section className="panel">
                <div className="panel-heading">
                    <span className="step-badge">
                        <Icon name="lock" size={15} />
                    </span>
                    <div className="panel-heading-text">
                        <h2>Encrypt and upload</h2>
                        <p className="hint">
                            Drop a file in the box below or choose it from your
                            device. The limit is 20 MB per file.
                        </p>
                    </div>
                </div>

                <UploadPanel
                    onUploaded={() => setRefreshToken((value) => value + 1)}
                />
            </section>

            <FileManager
                title="Recently uploaded"
                description="The 3 newest files in your account."
                limit={3}
                compact
                viewAllTo="/files"
                refreshToken={refreshToken}
            />
        </>
    );
}

export default UploadPage;
