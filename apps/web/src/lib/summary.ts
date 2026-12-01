/** Every number the site shows about tests, vectors, gas and sizes comes from results/summary.json. */
import raw from "../../../../results/summary.json";

export const summary = raw;

export const kGas = (n: number) => `${Math.round(n / 1000)}k`;
export const thousands = (n: number) => n.toLocaleString("en-US");
