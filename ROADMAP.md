# Roadmap

This is where NAILS is going, without dates. The order can change. Open an issue if something you need is missing.

## Now

Work for 0.4.0, the first release that enters a session by kexec.

- Close the [open findings](docs/threat-model.md#open-findings) of the threat model.
- Run sessions on more kinds of laptops and desktops. Graphics, lids, Wi-Fi, docks and firmware logs differ from one computer to the next.
- Scan a decoy's disk image with forensic tools after a session, every night.
- Let the window open on the decoy. It opens only in a hidden session until each desktop has passed a test of what the window leaves on the decoy.
- Put every program the entry needs into the release bundle.

## Next

- Add a rehearsal for your own setup. You write a marker in a session and then search the decoy's raw disk for it.
- Update a cloned system's copies of NAILS with one command instead of by hand.
- Make the first setup shorter, with fewer steps you have to do by hand.
- Bring the Tor mode to every supported distribution. The local network stays reachable.
- Test with desktop images. All distribution tests but one, on Fedora KDE Plasma, use cloud images without a desktop.
- Build and test for 64-bit ARM. There is no ARM download planned yet.

## Later

- Study what stays in RAM after a session and after the power-off ([#5](https://github.com/WitteShadovv/nails/issues/5)).
- Scan disk images of other distributions and file systems, and of a decoy after a power cut ([#6](https://github.com/WitteShadovv/nails/issues/6)).
- Watch real users set NAILS up and end sessions, and find where they go wrong.

## What comes first

When two things compete, safety and correctness come before reliability, and both come before new features.

## Feedback

If you want something moved up, open an issue. Describe the situation and the risk in general terms, because issues are public.
