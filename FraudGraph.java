package frauddetection;

import java.util.*;

/**
 * LAYER 4 — Graph-Based Identity Linkage Engine
 *
 * This is the CORE of the project and the main DAA component.
 *
 * Graph model:
 *   - Nodes: Person, Aadhaar, PAN, BankAccount, DeviceID, IPAddress
 *   - Edges: "has", "used", "linked_via" — undirected
 *
 * Algorithms implemented:
 *   1. BFS  — find all entities reachable from a given node (fraud ring discovery)
 *   2. DFS  — deep traversal for suspicious path detection
 *   3. Connected Components — find isolated fraud clusters (Union-Find / DFS-based)
 *   4. Degree Centrality — find the most connected node (hub = likely fraud coordinator)
 *   5. Cycle Detection — cycles in identity graphs = synthetic identity fraud
 *
 * All time complexities: O(V + E) where V = nodes, E = edges
 */
public class FraudGraph {

    // ──────────────────────────────────────────────────────────────
    // Node types
    // ──────────────────────────────────────────────────────────────
    public enum NodeType {
        PERSON, AADHAAR, PAN, BANK_ACCOUNT, DEVICE_ID, IP_ADDRESS
    }

    // ──────────────────────────────────────────────────────────────
    // Node: represents any entity in the system
    // ──────────────────────────────────────────────────────────────
    public static class Node {
        public final String id;       // unique identifier (e.g. "PERSON_Jatin", "IP_192.168.1.1")
        public final NodeType type;
        public boolean isFlagged;

        public Node(String id, NodeType type) {
            this.id = id;
            this.type = type;
            this.isFlagged = false;
        }

        @Override
        public String toString() {
            return String.format("[%s:%s%s]", type, id, isFlagged ? "★FLAGGED" : "");
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Adjacency list — the actual graph structure
    // Map: node ID → set of neighbor node IDs
    // ──────────────────────────────────────────────────────────────
    private final Map<String, Node> nodes       = new HashMap<>();
    private final Map<String, Set<String>> adjList = new HashMap<>();

    // ──────────────────────────────────────────────────────────────
    // Add a node to the graph
    // ──────────────────────────────────────────────────────────────
    public void addNode(String id, NodeType type) {
        nodes.putIfAbsent(id, new Node(id, type));
        adjList.putIfAbsent(id, new HashSet<>());
    }

    // ──────────────────────────────────────────────────────────────
    // Add an undirected edge between two nodes
    // Both nodes are auto-created if they don't exist
    // ──────────────────────────────────────────────────────────────
    public void addEdge(String fromId, NodeType fromType, String toId, NodeType toType) {
        addNode(fromId, fromType);
        addNode(toId, toType);
        adjList.get(fromId).add(toId);
        adjList.get(toId).add(fromId); // undirected
    }

    // ──────────────────────────────────────────────────────────────
    // Flag a node as suspicious
    // ──────────────────────────────────────────────────────────────
    public void flagNode(String id) {
        if (nodes.containsKey(id)) {
            nodes.get(id).isFlagged = true;
        }
    }

    // ──────────────────────────────────────────────────────────────
    // ALGORITHM 1: BFS — Breadth First Search
    // Starting from a source node, find ALL reachable nodes
    // Use case: given a suspicious person, find all linked devices/IPs/accounts
    // Time: O(V + E)
    // ──────────────────────────────────────────────────────────────
    public List<String> bfs(String startId) {
        List<String> visited = new ArrayList<>();
        if (!nodes.containsKey(startId)) return visited;

        Queue<String> queue = new LinkedList<>();
        Set<String> seen = new HashSet<>();

        queue.add(startId);
        seen.add(startId);

        while (!queue.isEmpty()) {
            String current = queue.poll();
            visited.add(current);

            for (String neighbor : adjList.get(current)) {
                if (!seen.contains(neighbor)) {
                    seen.add(neighbor);
                    queue.add(neighbor);
                }
            }
        }
        return visited;
    }

    // ──────────────────────────────────────────────────────────────
    // ALGORITHM 2: DFS — Depth First Search
    // Recursive traversal — goes deep into one path before backtracking
    // Use case: find deep hidden connections in fraud chains
    // Time: O(V + E)
    // ──────────────────────────────────────────────────────────────
    public List<String> dfs(String startId) {
        List<String> visited = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        dfsHelper(startId, seen, visited);
        return visited;
    }

    private void dfsHelper(String current, Set<String> seen, List<String> visited) {
        if (!nodes.containsKey(current) || seen.contains(current)) return;
        seen.add(current);
        visited.add(current);
        for (String neighbor : adjList.get(current)) {
            dfsHelper(neighbor, seen, visited);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // ALGORITHM 3: Connected Components
    // Find all separate fraud clusters in the graph
    // Use case: identify organized fraud rings operating independently
    // Time: O(V + E)
    // ──────────────────────────────────────────────────────────────
    public List<List<String>> findConnectedComponents() {
        Set<String> visited = new HashSet<>();
        List<List<String>> components = new ArrayList<>();

        for (String nodeId : nodes.keySet()) {
            if (!visited.contains(nodeId)) {
                List<String> component = new ArrayList<>();
                dfsForComponent(nodeId, visited, component);
                components.add(component);
            }
        }
        return components;
    }

    private void dfsForComponent(String current, Set<String> visited, List<String> component) {
        visited.add(current);
        component.add(current);
        for (String neighbor : adjList.get(current)) {
            if (!visited.contains(neighbor)) {
                dfsForComponent(neighbor, visited, component);
            }
        }
    }

    // ──────────────────────────────────────────────────────────────
    // ALGORITHM 4: Degree Centrality
    // Find which node has the most connections
    // Use case: the "hub" node is the fraud coordinator — key target
    // Time: O(V)
    // ──────────────────────────────────────────────────────────────
    public String findHighestDegreeNode() {
        String maxNode = null;
        int maxDegree = -1;
        for (Map.Entry<String, Set<String>> entry : adjList.entrySet()) {
            int degree = entry.getValue().size();
            if (degree > maxDegree) {
                maxDegree = degree;
                maxNode = entry.getKey();
            }
        }
        return maxNode;
    }

    public int getDegree(String nodeId) {
        return adjList.getOrDefault(nodeId, Collections.emptySet()).size();
    }

    // ──────────────────────────────────────────────────────────────
    // ALGORITHM 5: Cycle Detection (DFS-based)
    // An undirected graph has a cycle if DFS visits a node
    // that is already visited and is NOT the direct parent
    // Use case: detect synthetic identity loops (A→B→C→A)
    // Time: O(V + E)
    // ──────────────────────────────────────────────────────────────
    public boolean hasCycle() {
        Set<String> visited = new HashSet<>();
        for (String nodeId : nodes.keySet()) {
            if (!visited.contains(nodeId)) {
                if (dfsHasCycle(nodeId, null, visited)) return true;
            }
        }
        return false;
    }

    private boolean dfsHasCycle(String current, String parent, Set<String> visited) {
        visited.add(current);
        for (String neighbor : adjList.get(current)) {
            if (!visited.contains(neighbor)) {
                if (dfsHasCycle(neighbor, current, visited)) return true;
            } else if (!neighbor.equals(parent)) {
                // Found a visited node that isn't our parent = cycle!
                return true;
            }
        }
        return false;
    }

    // ──────────────────────────────────────────────────────────────
    // Check if a specific node is in a suspicious cluster
    // (cluster size > threshold)
    // ──────────────────────────────────────────────────────────────
    public boolean isInLargeCluster(String nodeId, int threshold) {
        List<String> cluster = bfs(nodeId);
        return cluster.size() > threshold;
    }

    // Count how many flagged neighbors a node has
    public int countFlaggedNeighbors(String nodeId) {
        int count = 0;
        for (String neighbor : adjList.getOrDefault(nodeId, Collections.emptySet())) {
            if (nodes.containsKey(neighbor) && nodes.get(neighbor).isFlagged) count++;
        }
        return count;
    }

    // ──────────────────────────────────────────────────────────────
    // Print entire graph (for debugging)
    // ──────────────────────────────────────────────────────────────
    public void printGraph() {
        System.out.println("\n===== FRAUD GRAPH =====");
        System.out.println("Nodes: " + nodes.size() + " | Edges (approx): " +
                adjList.values().stream().mapToInt(Set::size).sum() / 2);
        for (Map.Entry<String, Set<String>> entry : adjList.entrySet()) {
            String nodeInfo = nodes.get(entry.getKey()).toString();
            System.out.printf("  %s → %s%n", nodeInfo, entry.getValue());
        }
        System.out.println("=======================");
    }

    // ──────────────────────────────────────────────────────────────
    // Print all connected components with suspicion level
    // ──────────────────────────────────────────────────────────────
    public void printComponentAnalysis() {
        List<List<String>> components = findConnectedComponents();
        System.out.println("\n===== CONNECTED COMPONENT ANALYSIS =====");
        System.out.println("Total clusters found: " + components.size());
        for (int i = 0; i < components.size(); i++) {
            List<String> comp = components.get(i);
            String suspicion = comp.size() >= 5 ? "HIGH SUSPICION" :
                               comp.size() >= 3 ? "MEDIUM SUSPICION" : "LOW SUSPICION";
            System.out.printf("  Cluster #%d [size=%d] [%s]: %s%n",
                    i + 1, comp.size(), suspicion, comp);
        }
        System.out.println("Cycle detected: " + (hasCycle() ? "YES — possible synthetic fraud" : "NO"));
        System.out.println("Highest centrality node: " + findHighestDegreeNode() +
                " (degree=" + getDegree(findHighestDegreeNode()) + ")");
        System.out.println("=========================================");
    }
}
