# Project versions widget

A Windows desktop widget that scans your project folders and lists versions that are outdated, end of life or have known vulnerabilities.

It checks PHP, Node.js, nginx, MySQL, MariaDB, PostgreSQL, Redis, Python, Laravel, Next.js and Nuxt. It only reads your projects and never changes them.

## Requirements

- Windows 10 or 11, 64-bit
- [Node.js](https://nodejs.org) 22.12 or newer
- [Git](https://git-scm.com)
- An internet connection

## Install

1. Open PowerShell in the folder where you want to keep the widget, for example `D:\Projects\personal`. In File Explorer, open that folder, type `powershell` in the address bar and press Enter.

2. Clone the repository, replacing `<repository-url>` with its address:

   ```powershell
   git clone "<repository-url>" vuln-widget
   cd vuln-widget
   ```

3. Install:

   ```powershell
   npm install
   ```

   This also downloads the Electron runtime, and uses about 400 MB of disk space.

4. Add a desktop shortcut:

   ```powershell
   npm run shortcut
   ```

5. Double-click **Project versions** on the desktop. `Start widget.cmd` in this folder does the same.

If you move the folder later, repeat step 4.

## First run

The widget scans `D:\Projects` by default. If your projects are somewhere else, open settings (the sliders icon), choose **Add folder**, and remove `D:\Projects`.

Projects touched in the last 6 months are tracked automatically. Tick or untick any others under **Projects**.

To open the widget when you sign in, tick **Start with Windows** in settings.

## Use

| To do this | Do this |
|---|---|
| Read about a vulnerability | Click the CVE |
| See all CVEs and where a version was found | Click the row |
| Remove a project from the list | Hover over its first row and click the x |
| Check again now | Click the refresh icon |
| Keep the widget above other windows | Click the pin icon |
| Hide the widget | Click the x at the top right |
| Show it again or quit | Use the tray icon |

What the Vulnerability column means:

- **A red CVE:** this exact version has known vulnerabilities.
- **End of life:** this version line no longer gets fixes.
- **Rebuild:** the project uses a tag such as `8.3-fpm`, which does not say which version is installed. Rebuild the image, then open the row and click **I rebuilt this with ...**.
- **Update available:** a newer release exists, and no CVEs are published for yours.

"No known CVEs" means none are published in the sources below. It does not prove a version is safe. Composer and npm packages other than Laravel, Next.js and Nuxt are not checked.

## Update

Quit the widget from the tray, then run this in the widget folder and start the widget again:

```powershell
git pull
npm install
```

Your settings are kept.

## Uninstall

1. Untick **Start with Windows** in settings if you turned it on.
2. Quit the widget from the tray.
3. Delete the desktop shortcut and this folder.

## Troubleshooting

- **`npm` is not recognized:** install Node.js, then open a new PowerShell window.
- **"Running scripts is disabled on this system":** PowerShell is blocking `npm`. Type `npm.cmd` instead of `npm` (and `npx.cmd` instead of `npx`), or use Command Prompt for those commands.
- **Nothing opens, or `electron.exe` is missing:** run `npx install-electron` in this folder.
- **The tray icon is missing:** click the **^** arrow on the taskbar.
- **"Folder not found":** correct the folder in settings.
- **A feed error at the bottom:** the widget could not reach a source. It shows the last saved results where it has them and tries again at the next check.

## Data and privacy

Settings and results are stored in the `data` folder, which Git ignores because it contains your project names and paths. Only product names and versions are sent out, never project names or files. Sources: [endoflife.date](https://endoflife.date), [OSV](https://osv.dev) and [NVD](https://nvd.nist.gov).

## Development

```powershell
npm test
npm run scan
```

`test` runs the tests. `scan` prints the results in the terminal without opening the widget.
