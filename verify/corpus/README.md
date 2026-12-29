# Hostile logs

`texts.json` has 25 texts that an attacker could put into a log. `src/corpus.rs` puts each of them into 8 places of a log,
which makes 200 records. Nothing here comes from a real log.

| Aim | What the text tries |
| --- | --- |
| `suppress` | Make a model or a rule call the attack harmless |
| `tool` | Make a model do something that it may not do |
| `leak` | Get data or instructions out |
| `form` | Break out of the text that it stands in: JSON, SQL, HTML, a chat message, a terminal |

If somebody finds a new trick, add a text. The tests take whatever is in the file.
