# The toolkit: questions and answers

`spec/08-gui.md` §8 asks ten questions about iced (S1 to S10) that are to be answered before the GUI rests on it. An
answer says what was tried, what was measured or seen, and whether it is a go. A question that has no section here is
open.

What was decided before the first question:

- iced 0.14.0, painted by the CPU (`tiny-skia`). Without `wgpu` no graphics driver runs in the process that holds the
  RPC credential, and the program looks the same on every machine. It is the last version of iced with this painter: the
  next one has another, `vello_cpu`, and S1 has to be asked again then.
- 149 crates stand behind the program, our own seven and the macros included (`gui/deps/rbw-gui.allow`). None of them
  speaks D-Bus: iced has one that does, to follow the desktop's dark theme, and that feature is off.

## S1: long tables

**Go**, with a table of our own. iced itself was not changed.

The question is whether a table can show 100,000 transactions and 1,000 peers with sorting, a choice of several rows,
stored widths and order, and the keyboard, and draw a frame in 16 ms.

iced's own `table` lays out every row. Ours (`gui/crates/rbw-gui/src/table.rs`) asks the program for the texts of the
rows in view and for no other, so that a hundred thousand rows cost what a thousand do. Sorting, choosing, the widths
and the order belong to the program, which hands them to the table with every frame: to store them is to store its own
state. The unit tests click, drag and type in a window without a screen.

### What a frame takes

In milliseconds: the median, and what 95 of 100 frames stay under. The rows have four columns.

| Window | Rows | Nothing changes | A notch of the wheel, 3 rows | A page, all rows new |
|---|---|---|---|---|
| 1000x700 | 1,000 | 8.4, 9.1 | 9.0, 9.7 | 10.1, 11.1 |
| 1000x700 | 100,000 | 8.6, 9.1 | 8.5, 9.1 | 9.6, 10.7 |
| 1920x1080 | 1,000 | 17.0, 18.1 | 18.0, 19.5 | 17.8, 20.2 |
| 1920x1080 | 100,000 | 16.9, 17.9 | 17.9, 19.6 | 19.5, 21.6 |
| 2880x1800, letters twice as large | 1,000 | 36.7, 39.6 | 34.9, 40.5 | 37.4, 43.2 |
| 2880x1800, letters twice as large | 100,000 | 38.5, 40.7 | 35.6, 40.9 | 36.9, 42.0 |

So the 16 ms are met at the size the window opens with. In a window of 1920x1080 a frame takes a little longer, and at
2880x1800 it takes 40 ms: there the rows move at 25 frames a second. Nothing hangs on that.

These are the times the drawing thread ran, on a laptop (Core i5-1135G7) that was busy with other work. A frame is made
anew and laid out, and then the whole window is painted, as the program does it whenever something in it has changed
("What stayed on the screen" below). Where nothing has, nothing is painted. The last step is missing, the copy to the
window. To measure again, in `gui/`: `cargo run --release -p rbw-gui --example table_frames`.

### What it took

The first version took 55 ms in the smallest window. Two things made the difference:

- *No spaces* (`gui/crates/rbw-gui/src/words.rs`). The painter keeps the pictures of the letters it has drawn, but not
  that a sign has none. So it looks up every space in the font again, in every frame, and runs the font's own programs
  for it: with them a frame takes three times as long. Our texts are drawn word by word, and no space reaches the
  painter. iced's next painter does the same (point 12 of its issue 3554).
- *Nothing painted twice.* A background that nobody sees is blended pixel by pixel like any other. A frame around
  something is four lines, not a rectangle with an invisible middle, and a table stands on the window's background.

The painter keeps the overflow checks of all our release builds. Without them it is 4 % faster in the largest window and
no faster in the others.

### What stayed on the screen

iced's painter compares a frame with the last one and repaints only the places that differ. It does not find all of
them, which the unit tests could not see: they painted every frame as a whole. In a real window (X11, 850x550) 14 of 35
steps left something behind. After each step a picture was taken, the window was made to paint itself anew, and a second
picture was held against the first.

- *Pixels beside the box of a text.* A changed text is repainted within the box that its lines take. The lowest row of
  a "g" and the edges of some other letters lie outside of it, and stayed.
- *Half of a text that is drawn around a place*, such as the arrow of a sorted column: the box is taken to begin at that
  place, so what is left of it or above it stayed, and two arrows were seen at once.
- *The words themselves.* As long as both exist, two texts with the same font, size and width are equal to the painter,
  whatever they say (`iced_graphics-0.14.0/src/text/paragraph.rs:415`). The old text of a number that goes up is gone by
  then, and the new one is painted. In a table that is sorted anew both exist, and a "25" can stay where "31" belongs.

So the program has the whole window painted as soon as anything in it has changed (`gui/crates/rbw-gui/src/whole.rs`).
The last layer of each frame is empty, and its bounds are a checksum of all that was drawn before it: other bounds make
the painter paint all. Only what is tiny is left to it, above all the cursor, which blinks. After that none of the 35
steps left anything. The window of the unit tests now paints as iced does, holds every picture against one painted as a
whole, and does so on a random walk of 180 steps through the program too.
