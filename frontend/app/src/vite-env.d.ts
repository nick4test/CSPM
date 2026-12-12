/// <reference types="vite/client" />

declare module "cytoscape-fcose" {
  import type cytoscape from "cytoscape";
  const plugin: cytoscape.Ext;
  export default plugin;
}
