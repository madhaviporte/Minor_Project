import { formatFileSize } from "../utils/formatFileSize";
import { describeFileType } from "../utils/fileType";
import Icon from "./Icon";

/**
 * Compact file picker + the currently selected file.
 *
 * There is deliberately no `accept` attribute here: it would filter the
 * picker down to a list of extensions (older versions of this project even
 * limited it to .txt). Without it, every file type can be chosen - PDF, Word,
 * Excel, images, audio, video, text and anything else - and the backend still
 * only ever accepts encrypted .sfs files.
 */
function FileSelector({
    file,
    onFileChange,
    onClear,
    disabled,
    title,
    subtitle,
    actionLabel = "Browse",
    ariaLabel = "Select a file"
}) {
    const fileType = file ? describeFileType(file) : null;

    function handleChange(event) {
        const selectedFile = event.target.files[0] || null;

        // Clear the native input so picking the same file twice in a row still
        // fires onChange. The selected file itself is kept in React state.
        event.target.value = "";

        onFileChange(selectedFile);
    }

    return (
        <div className="file-select">
            <label className="dropzone">
                <span className="dropzone-icon">
                    <Icon name="upload" size={19} />
                </span>

                <span className="dropzone-text">
                    <span className="dropzone-title">{title}</span>
                    <span className="dropzone-sub">{subtitle}</span>
                </span>

                <span className="dropzone-cta">{actionLabel}</span>

                <input
                    className="file-input"
                    type="file"
                    onChange={handleChange}
                    disabled={disabled}
                    aria-label={ariaLabel}
                />
            </label>

            {file && (
                <div className="selected-file">
                    <span className="selected-file-icon">
                        <Icon name={fileType.icon} size={17} />
                    </span>

                    <div className="selected-file-text">
                        <span className="selected-file-name" title={file.name}>
                            {file.name}
                        </span>
                        <span className="selected-file-meta">
                            {fileType.label} &middot; {formatFileSize(file.size)}
                        </span>
                    </div>

                    {onClear && (
                        <button
                            type="button"
                            className="icon-button"
                            onClick={onClear}
                            disabled={disabled}
                            aria-label="Remove the selected file"
                            title="Remove the selected file"
                        >
                            <Icon name="x" size={16} />
                        </button>
                    )}
                </div>
            )}
        </div>
    );
}

export default FileSelector;
