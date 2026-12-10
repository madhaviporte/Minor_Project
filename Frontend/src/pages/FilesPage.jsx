import FileManager from "../components/FileManager";
import OutgoingShares from "../components/OutgoingShares";

/**
 * "My Stored Files" page: the same file manager as the dashboard, without the
 * upload panel, so the list has more room.
 */
function FilesPage() {
    return (
        <>
            <section className="page-head">
                <h1>My Stored Files</h1>
                <p>
                    Every file here is stored encrypted. Download keeps a copy of the{" "}
                    <code>.sfs</code> file, Decrypt restores the original with your
                    password, and Delete removes it from the server for good.
                </p>
            </section>

            <FileManager
                title="Stored files"
                description="Only files that belong to your account are listed. Share gives another account access to one encrypted file."
                limit={10}
            />

            <OutgoingShares />
        </>
    );
}

export default FilesPage;
