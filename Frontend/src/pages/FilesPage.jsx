import { Link, useSearchParams } from "react-router-dom";

import FileManager from "../components/FileManager";
import Icon from "../components/Icon";

/**
 * "My Files" page: the same file manager as before, with a wider layout.
 *
 * The top bar search opens this page as /files?q=term, so the term is passed
 * to the list as its starting search instead of being searched twice.
 */
function FilesPage() {
    const [searchParams] = useSearchParams();
    const query = searchParams.get("q") || "";

    return (
        <>
            <section className="page-head page-head-row">
                <div>
                    <h1>My Files</h1>
                    <p>
                        Every file here is stored encrypted. Download keeps a copy
                        of the <code>.sfs</code> file, Decrypt restores the original,
                        and Delete removes it from the server for good.
                    </p>
                </div>

                <div className="page-actions">
                    <Link to="/upload" className="btn btn-primary">
                        <Icon name="upload" size={16} />
                        Upload file
                    </Link>
                </div>
            </section>

            <FileManager
                key={query}
                title="Stored files"
                description="Only files that belong to your account are listed. Share gives another account access to one encrypted file."
                limit={10}
                initialSearch={query}
            />
        </>
    );
}

export default FilesPage;
