<!--
SPDX-FileType: DOCUMENTATION
SPDX-FileCopyrightText: 2026 H2Lab Development Team
SPDX-License-Identifier: Apache-2.0
-->
# pyGdbToolkit has moved

The `pyGdbToolkit` distribution has been renamed to
[`silicore-toolkit`](https://pypi.org/project/silicore-toolkit/). This
notice-only package does not install the new distribution. Install it directly:

```console
python -m pip uninstall pyGdbToolkit
python -m pip install silicore-toolkit
```

The dashboard executable is now `silicore-dashboard` and its Python package is
`silicore_dashboard`; replace uses of `pyGdbClient`. The `pyGdbToolkit` and
`pyGdbServer` Python modules and the `pyGdbServer` command keep their names.
Reinstall any optional extras under the new name, for example
`python -m pip install 'silicore-toolkit[copilot]'`.

The transition package intentionally has no dependency on `silicore-toolkit`.
When upgrading an older `pyGdbToolkit` installation, pip installs dependencies
before uninstalling the old distribution; that uninstallation would otherwise
remove the shared toolkit and server modules just installed by the new package.
Upgrading to this notice package removes the old implementation, so follow the
two commands above to finish migrating.

## Publishing the transition

Publish `silicore-toolkit` first, then build and publish this directory as a
separate distribution under the existing `pyGdbToolkit` PyPI project. Version
1.3.1 follows the currently published 1.3.0; verify that it is still available
before publishing and increase it if needed. This package contains no modules
or executables of its own. Publishing requires access to the existing PyPI
project; a repository change alone cannot update its published page.

After tagging the release, build each distribution separately:

```console
python -m build --outdir dist/silicore-toolkit .
python -m build --outdir dist/pygdbtoolkit-transition migration/pygdbtoolkit
```

The default build creates a source archive and then builds the wheel from that
archive, avoiding stale files in an existing checkout's `build/` directory.
Check the archives before uploading them to their respective PyPI projects.
