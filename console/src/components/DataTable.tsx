import { Table, type TableProps } from "glass-ui-solid";

// <Table> is generic, and JSX cannot be given its type parameter: the one
// cast that lets a page write <DataTable<Row> …/> with typed columns.
export function DataTable<T>(props: TableProps<T>) {
  return <Table {...(props as unknown as TableProps<Record<string, unknown>>)} />;
}
