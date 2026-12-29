# What is not proved

Every property that a program of the core promises is proved, or is on this list. `PROPERTIES.md` has
the promises, and those of programs that do not exist yet.

## Every program

| Property | Why | Tests, and what they miss | What could go wrong | Decision |
| --- | --- | --- | --- | --- |
| It reads each message from its input and writes each reply to its output | Not started. The proof covers everything between the two | The known answers, damaged requests and hundreds of thousands of random cases run through the finished program. A fault that needs a special timing could stay hidden | The service gets no reply or a damaged one. It then deletes nothing, or tries again | Open |
| A refusal names the request that it refuses | Not started | A test for every damaged length | A confusing log line. The service treats every refusal the same | Open |
| The numbers in the service's replies mean what `outside.rt` says that they mean | The proof takes the meaning from there. For example, it cannot see if "refused" is read as "promoted" | The tests of each stage run the finished program with the real service, and planted mistakes of this kind fail them, except one: a parser repairer that takes an unknown reply for a promotion. The service never sends such a reply | A stage believes that something happened that did not | Open |

## The compiler

| Property | Why | What could go wrong | Decision |
| --- | --- | --- | --- |
| The pinned compiler is what its source gives | It is a community build. Nobody here has repeated the bootstrap, which takes 4 to 6 hours | A changed compiler could accept a false proof or build a wrong program | Open. Repeat the bootstrap before real logs arrive |
| The compiler reads Rattle source as we mean it | Its authors trust this step without a proof | The tests of the finished program can find it, and the proof cannot | Open |
