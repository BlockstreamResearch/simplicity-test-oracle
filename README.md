# simplicity-test-oracle

A stand-in price oracle for testing Simplicity contracts on Liquid and Bitcoin. It signs any
price you ask for, in your browser, with public test keys: for testing only.

**<https://blockstreamresearch.github.io/simplicity-test-oracle/>**

- [Tutorial 1: add a price oracle to a SimplicityHL program](https://blockstreamresearch.github.io/simplicity-test-oracle/simplicity-oracle-tutorial.html)
- [Tutorial 2: oracle key certificates](https://blockstreamresearch.github.io/simplicity-test-oracle/simplicity-oracle-certificates.html)

## Run it locally

Serve the folder and open <http://localhost:8402/>:

```sh
npx serve -l 8402
```

Run the tests:

```sh
node --test
```

Plain HTML and JavaScript, with no build step.

## License

[MIT](LICENSE)
